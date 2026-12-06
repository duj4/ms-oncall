// Package integrationkeyexpiry schedules and delivers Integration Key expiry reminders.
package integrationkeyexpiry

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/target/goalert/config"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/email"
	"github.com/target/goalert/notification/nfymsg"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/util/sqlutil"
)

const (
	queue        = "integration-key-expiry"
	scanInterval = 5 * time.Minute
	scanBatch    = 64
	enqueueBatch = 256
	queueLimit   = 2048
	maxAttempts  = 4
	sendTimeout  = 30 * time.Second
)

type scanArgs struct{}

func (scanArgs) Kind() string { return "integration_key_expiry_scan" }

type deliveryArgs struct {
	ID uuid.UUID `json:"id"`
}

func (deliveryArgs) Kind() string { return "integration_key_expiry_delivery" }

type Worker struct {
	db               *sql.DB
	config           *config.Store
	sender           *notification.Manager
	inserter         *river.Client[*sql.Tx]
	universalEnabled bool
}

func New(db *sql.DB, config *config.Store, sender *notification.Manager, inserter *river.Client[*sql.Tx], universalEnabled bool) *Worker {
	return &Worker{db: db, config: config, sender: sender, inserter: inserter, universalEnabled: universalEnabled}
}

func (w *Worker) Register(workers *river.Workers) {
	river.AddWorker(workers, river.WorkFunc(func(ctx context.Context, _ *river.Job[scanArgs]) error {
		if err := w.Scan(ctx); err != nil {
			return errors.New("integration key expiry scan failed")
		}
		return nil
	}))
	river.AddWorker(workers, river.WorkFunc(func(ctx context.Context, j *river.Job[deliveryArgs]) error {
		return w.deliver(ctx, j.Args.ID)
	}))
}

// Start installs a single periodic scan via River's coordinator. The database
// cursor also serializes overlapping scans and retains progress across restarts.
func (w *Worker) Start(client *river.Client[pgx.Tx]) error {
	if err := client.Queues().Add(queue, river.QueueConfig{MaxWorkers: 4}); err != nil {
		return err
	}
	client.PeriodicJobs().Add(river.NewPeriodicJob(river.PeriodicInterval(scanInterval), func() (river.JobArgs, *river.InsertOpts) {
		return scanArgs{}, &river.InsertOpts{Queue: queue, Priority: 1, MaxAttempts: 1}
	}, &river.PeriodicJobOpts{RunOnStart: true}))
	return nil
}

func currentPolicy(ctx context.Context, cfg *config.Store, tx *sql.Tx) (config.Config, expiryrecipient.Policy, error) {
	current, err := cfg.ReadCurrent(permission.SystemContext(ctx, "IntegrationKeyExpiry"), tx)
	if err != nil {
		return config.Config{}, expiryrecipient.Policy{}, err
	}
	policy, err := expiryrecipient.NewPolicy(current.IntegrationKeyExpiry.AllowedEmailDomains)
	return current, policy, err
}

func effectiveStage(expires, observed time.Time) (stage int, end time.Time) {
	remaining := expires.Sub(observed)
	switch {
	case remaining <= 0 || remaining > 336*time.Hour:
		return 0, time.Time{}
	case remaining > 168*time.Hour:
		return 14, expires.Add(-168 * time.Hour)
	case remaining > 24*time.Hour:
		return 7, expires.Add(-24 * time.Hour)
	default:
		return 1, expires
	}
}

func (w *Worker) deliver(ctx context.Context, id uuid.UUID) error {
	result, err := w.admit(ctx, id)
	if err != nil {
		return errors.New("integration key expiry admission failed")
	}
	if result.wait > 0 {
		return river.JobSnooze(result.wait)
	}
	if result.msg.ID == "" {
		return nil
	}
	sendCtx, cancel := context.WithDeadline(result.cfg.Context(ctx), result.sendBy)
	_, sendErr := w.sender.SendMessage(sendCtx, result.msg)
	cancel()

	state := "sent"
	switch {
	case sendErr == nil:
	case errors.Is(sendErr, nfymsg.ExpirySMTPPermanent):
		state = "permanent_failure"
	case result.attempt < maxAttempts:
		return river.JobSnooze(retryDelay(result.attempt))
	case errors.Is(sendErr, nfymsg.ExpirySMTPUncertain):
		state = "uncertain"
	default:
		state = "exhausted"
	}
	if _, err := w.db.ExecContext(ctx, `UPDATE integration_key_expiry_reminders SET state=$2
		WHERE id=$1 AND state='queued' AND attempts=$3`, id, state, result.attempt); err != nil {
		return errors.New("integration key expiry result persistence failed")
	}
	return nil
}

func retryDelay(attempt int) time.Duration {
	return time.Minute << (attempt - 1)
}

type admission struct {
	msg     nfymsg.IntegrationKeyExpiry
	cfg     config.Config
	wait    time.Duration
	sendBy  time.Time
	attempt int
}

func (w *Worker) admit(ctx context.Context, id uuid.UUID) (admission, error) {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return admission{}, err
	}
	defer sqlutil.Rollback(ctx, "integration key expiry admission", tx)
	if _, err := tx.ExecContext(ctx, "LOCK TABLE config IN ROW SHARE MODE"); err != nil {
		return admission{}, err
	}
	k, err := lockDeliveryTarget(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return admission{}, nil
	}
	if err != nil {
		return admission{}, err
	}
	var phase, attempts int
	var digest []byte
	err = tx.QueryRowContext(ctx, `SELECT stage, destination_digest, attempts
		FROM integration_key_expiry_reminders WHERE id=$1 AND state='queued' FOR UPDATE`,
		id).Scan(&phase, &digest, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return admission{}, nil
	}
	if err != nil {
		return admission{}, err
	}
	stage, end := effectiveStage(k.expires, k.observed)
	if stage != phase || !w.validKey(k) || attempts >= maxAttempts {
		state := "expired"
		if attempts >= maxAttempts {
			state = "uncertain"
		}
		if _, err := tx.ExecContext(ctx, "UPDATE integration_key_expiry_reminders SET state=$2 WHERE id=$1", id, state); err != nil {
			return admission{}, err
		}
		return admission{}, tx.Commit()
	}
	cfg, policy, err := currentPolicy(ctx, w.config, tx)
	if err != nil {
		return admission{}, err
	}
	wait := admission{wait: min(scanInterval, end.Sub(k.observed))}
	if !email.ExpirySMTPReady(cfg) {
		return wait, nil
	}

	var address string
	var methodID uuid.UUID
	err = eachRecipient(ctx, tx, cfg, policy, k, func(candidate string, source uuid.UUID) (bool, error) {
		if digestMatches(k.keyID, candidate, digest) {
			address, methodID = candidate, source
		}
		return address != "", nil
	})
	if err != nil {
		return admission{}, err
	}
	if address == "" {
		return wait, nil
	}
	if methodID != uuid.Nil {
		current, err := organization.LockCurrentAdministratorEmail(ctx, tx, k.orgID, k.kind == integrationkey.TypeUniversal, methodID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return admission{}, err
		}
		if normalized, ok := expiryrecipient.Normalize(current); !ok || normalized != address {
			return wait, nil
		}
	}
	// Re-observe the database clock after qualification. An exhausted window
	// may never acquire another attempt, even if qualification was slow.
	started := time.Now()
	var observed time.Time
	if err := tx.QueryRowContext(ctx, "SELECT integration_key_clock()").Scan(&observed); err != nil {
		return admission{}, err
	}
	sendFor := min(sendTimeout, end.Sub(observed))
	if sendFor <= 0 {
		return admission{wait: time.Millisecond}, nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE integration_key_expiry_reminders SET attempts=attempts+1 WHERE id=$1", id); err != nil {
		return admission{}, err
	}
	if err := tx.Commit(); err != nil {
		return admission{}, err
	}
	return admission{
		cfg: cfg, sendBy: started.Add(sendFor), attempt: attempts + 1,
		msg: nfymsg.IntegrationKeyExpiry{
			Base:             nfymsg.Base{ID: id.String(), Dest: email.NewEmailDest(address)},
			OrganizationName: k.orgName, ServiceName: k.serviceName, IntegrationName: k.integrationName,
			ExpiresAt: k.expires, Remaining: k.expires.Sub(observed),
			ManagementPath: "/services/" + k.serviceID.String() + "/integration-keys",
		},
	}, nil
}

// Lock the Service before the Key and the reminder, matching the order of
// deletion and the FK cascade. The Org lock serializes direct Org recipient
// updates, just as the Service lock does for direct Service updates.
func lockDeliveryTarget(ctx context.Context, tx *sql.Tx, id uuid.UUID) (target, error) {
	var k target
	err := tx.QueryRowContext(ctx, `
		SELECT s.id FROM integration_key_expiry_reminders r
		JOIN integration_keys k ON k.audit_resource_id=r.key_audit_id
		JOIN services s ON s.id=k.service_id
		JOIN normal_organizations n ON n.organization_id=s.organization_id
		WHERE r.id=$1 AND r.state='queued' FOR SHARE OF s,n`, id).Scan(&k.serviceID)
	if err != nil {
		return target{}, err
	}
	err = tx.QueryRowContext(ctx, `
		SELECT k.audit_resource_id, k.expires_at, k.revoked_at IS NOT NULL, k.type, k.name,
			s.name, o.id, o.display_name, integration_key_clock()
		FROM integration_key_expiry_reminders r
		JOIN integration_keys k ON k.audit_resource_id=r.key_audit_id
		JOIN services s ON s.id=k.service_id
		JOIN organizations o ON o.id=s.organization_id AND o.classification='NORMAL'
		WHERE r.id=$1 AND k.service_id=$2 AND r.state='queued' FOR SHARE OF k`, id, k.serviceID).Scan(
		&k.keyID, &k.expires, &k.revoked, &k.kind, &k.integrationName, &k.serviceName, &k.orgID, &k.orgName, &k.observed)
	return k, err
}
