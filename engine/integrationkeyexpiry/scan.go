package integrationkeyexpiry

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/target/goalert/config"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/notification/email"
	"github.com/target/goalert/util/sqlutil"
)

type target struct {
	keyID, orgID, serviceID               uuid.UUID
	kind                                  integrationkey.Type
	expires, observed                     time.Time
	revoked                               bool
	orgName, serviceName, integrationName string
}

func (w *Worker) validKey(k target) bool {
	if k.revoked || k.orgID == uuid.Nil {
		return false
	}
	switch k.kind {
	case integrationkey.TypeGeneric, integrationkey.TypeGrafana, integrationkey.TypeSite24x7,
		integrationkey.TypePrometheusAlertmanager, integrationkey.TypeEmail:
		return true
	case integrationkey.TypeUniversal:
		return w.universalEnabled
	default:
		return false
	}
}

func (w *Worker) Scan(ctx context.Context) error {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlutil.Rollback(ctx, "integration key expiry scan", tx)
	// A cursor keeps already-processed keys or keys without recipients from
	// monopolizing the start of each scan. Postgres times define the cutoffs.
	err = tx.QueryRowContext(ctx, `SELECT singleton FROM integration_key_expiry_scan
		WHERE singleton FOR UPDATE SKIP LOCKED`).Scan(new(bool))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `DELETE FROM integration_key_expiry_reminders WHERE id IN (
		SELECT id FROM integration_key_expiry_reminders
		WHERE stage_end < integration_key_clock() - interval '24 hours'
		ORDER BY stage_end LIMIT 512)`)
	if err != nil {
		return err
	}
	cfg, policy, err := currentPolicy(ctx, w.config, tx)
	if err != nil {
		return err
	}
	if !email.ExpirySMTPReady(cfg) || len(cfg.IntegrationKeyExpiry.AllowedEmailDomains) == 0 {
		return tx.Commit()
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM integration_key_expiry_reminders WHERE state='queued'`).Scan(&pending); err != nil {
		return err
	}
	budget := min(enqueueBatch, queueLimit-pending)
	if budget <= 0 {
		return tx.Commit()
	}
	keys, err := scanTargets(ctx, tx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := w.enqueue(ctx, tx, cfg, policy, k, &budget); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE integration_key_expiry_scan SET after_expiration=$1, after_key=$2
			WHERE singleton`, k.expires, k.keyID); err != nil {
			return err
		}
		if budget == 0 {
			break
		}
	}
	if len(keys) < scanBatch && budget > 0 {
		_, err = tx.ExecContext(ctx, `UPDATE integration_key_expiry_scan
			SET after_expiration=DEFAULT, after_key=DEFAULT WHERE singleton`)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanTargets(ctx context.Context, tx *sql.Tx) ([]target, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH decision AS MATERIALIZED (SELECT integration_key_clock() AS observed)
		SELECT k.audit_resource_id, k.type, k.expires_at, s.id, o.id, decision.observed
		FROM integration_keys k JOIN services s ON s.id=k.service_id
		JOIN organizations o ON o.id=s.organization_id AND o.classification='NORMAL'
		JOIN normal_organizations n ON n.organization_id=o.id AND n.organization_classification=o.classification
		CROSS JOIN integration_key_expiry_scan c CROSS JOIN decision
		WHERE c.singleton AND k.revoked_at IS NULL
			AND k.expires_at > decision.observed AND k.expires_at <= decision.observed + interval '336 hours'
			AND (k.expires_at, k.audit_resource_id) > (c.after_expiration, c.after_key)
		ORDER BY k.expires_at, k.audit_resource_id LIMIT $1`, scanBatch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []target
	for rows.Next() {
		var k target
		if err := rows.Scan(&k.keyID, &k.kind, &k.expires, &k.serviceID, &k.orgID, &k.observed); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (w *Worker) enqueue(ctx context.Context, tx *sql.Tx, cfg config.Config, policy expiryrecipient.Policy, k target, budget *int) error {
	stage, end := effectiveStage(k.expires, k.observed)
	if stage == 0 || !w.validKey(k) {
		return nil
	}
	// Gather the bounded new set before inserting. A SQL rows iterator owns the
	// connection while it is open, so visitors cannot issue nested writes.
	existing, err := stageDigests(ctx, tx, k.keyID, stage)
	if err != nil {
		return err
	}
	var candidates [][32]byte
	err = eachRecipient(ctx, tx, cfg, policy, k, func(address string, _ uuid.UUID) (bool, error) {
		digest := destinationDigest(k.keyID, address)
		if !existing[digest] {
			candidates = append(candidates, digest)
			existing[digest] = true
		}
		return len(candidates) >= *budget, nil
	})
	if err != nil {
		return err
	}
	for _, digest := range candidates {
		var id uuid.UUID
		err = tx.QueryRowContext(ctx, `INSERT INTO integration_key_expiry_reminders (key_audit_id, stage, destination_digest, stage_end)
			VALUES ($1,$2,$3,$4) ON CONFLICT (key_audit_id, stage, destination_digest) DO NOTHING RETURNING id`,
			k.keyID, stage, digest[:], end).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := w.inserter.InsertTx(ctx, tx, deliveryArgs{ID: id}, &river.InsertOpts{Queue: queue, Priority: 2, MaxAttempts: 8}); err != nil {
			return err
		}
		*budget--
	}
	return nil
}

func stageDigests(ctx context.Context, tx *sql.Tx, key uuid.UUID, stage int) (map[[32]byte]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT destination_digest FROM integration_key_expiry_reminders WHERE key_audit_id=$1 AND stage=$2`, key, stage)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[[32]byte]bool)
	for rows.Next() {
		var digest []byte
		if err := rows.Scan(&digest); err != nil {
			return nil, err
		}
		out[[32]byte(digest)] = true
	}
	return out, rows.Err()
}
