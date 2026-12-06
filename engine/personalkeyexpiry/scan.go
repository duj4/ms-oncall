package personalkeyexpiry

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/target/goalert/apikey/personal"
	"github.com/target/goalert/engine/internal/keyexpiry"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/util/sqlutil"
)

const (
	scanBatch    = 64
	enqueueBatch = 256
	queueLimit   = 2048
)

// Scan enqueues a bounded page without admitting any SMTP side effects.
func (w *Worker) Scan(ctx context.Context) error {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlutil.Rollback(ctx, "personal key expiry scan", tx)
	var after time.Time
	var afterID uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT after_expiration,after_key FROM personal_key_expiry_scan
		WHERE singleton FOR UPDATE SKIP LOCKED`).Scan(&after, &afterID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	// Keep earlier stages deduplicated until the key expires, and release
	// a bounded number of old rows on every pass even while SMTP is paused.
	_, err = tx.ExecContext(ctx, `DELETE FROM personal_key_expiry_reminders WHERE id IN (
		SELECT id FROM personal_key_expiry_reminders
		WHERE retain_until<(SELECT public.personal_key_clock()) ORDER BY retain_until LIMIT 512)`)
	if err != nil {
		return err
	}
	cfg, policy, err := w.currentPolicy(ctx, tx)
	if err != nil {
		return err
	}
	if !ready(cfg) || len(cfg.IntegrationKeyExpiry.AllowedEmailDomains) == 0 {
		return tx.Commit()
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM personal_key_expiry_reminders
		WHERE state='queued' AND stage_end>(SELECT public.personal_key_clock())`).Scan(&pending); err != nil {
		return err
	}
	budget := min(enqueueBatch, queueLimit-pending)
	if budget <= 0 {
		return tx.Commit()
	}
	keys, err := personal.ExpiryTargets(ctx, tx, after, afterID, scanBatch)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if err := w.enqueue(ctx, tx, policy, key.ID, &budget); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE personal_key_expiry_scan SET after_expiration=$1, after_key=$2
			WHERE singleton`, key.Expires, key.ID); err != nil {
			return err
		}
		if budget == 0 {
			return tx.Commit()
		}
	}
	if len(keys) < scanBatch {
		if _, err := tx.ExecContext(ctx, `UPDATE personal_key_expiry_scan
			SET after_expiration=DEFAULT,after_key=DEFAULT WHERE singleton`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (w *Worker) enqueue(ctx context.Context, tx *sql.Tx, policy expiryrecipient.Policy, id uuid.UUID, budget *int) error {
	key, err := personal.LockExpiryTarget(ctx, tx, id, true)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !key.Current) {
		return nil
	}
	if err != nil {
		return err
	}
	stage, end := keyexpiry.Stage(key.Expires, key.Observed)
	if stage == 0 {
		return nil
	}
	existing, err := stageDigests(ctx, tx, key.ID, stage)
	if err != nil {
		return err
	}
	var digests [][32]byte
	err = eachEmail(ctx, tx, key.Owner, policy, false, func(address string) bool {
		digest := destinationDigest(key.ID, address)
		if !existing[digest] {
			digests = append(digests, digest)
			existing[digest] = true
		}
		return len(digests) == *budget
	})
	if err != nil {
		return err
	}
	for _, digest := range digests {
		var id uuid.UUID
		// A scan can cross a stage boundary while reading eligible emails.
		err := tx.QueryRowContext(ctx, `INSERT INTO personal_key_expiry_reminders
			(key_id,stage,destination_digest,stage_end,retain_until)
			SELECT id,$2,$3,$4,expires_at+interval '24 hours' FROM personal_graphql_api_keys
			WHERE id=$1 AND revoked_at IS NULL AND $4>public.personal_key_clock()
			ON CONFLICT (key_id,stage,destination_digest) DO NOTHING RETURNING id`,
			key.ID, stage, digest[:], end).Scan(&id)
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
	rows, err := tx.QueryContext(ctx, `SELECT destination_digest FROM personal_key_expiry_reminders WHERE key_id=$1 AND stage=$2`, key, stage)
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
