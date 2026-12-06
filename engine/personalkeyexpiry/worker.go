// Package personalkeyexpiry schedules and delivers Owner-only Personal API Key reminders.
package personalkeyexpiry

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/target/goalert/apikey/personal"
	"github.com/target/goalert/config"
	"github.com/target/goalert/engine/internal/keyexpiry"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/email"
	"github.com/target/goalert/notification/nfymsg"
	"github.com/target/goalert/util/sqlutil"
)

const queue = "personal-key-expiry"

type scanArgs struct{}

func (scanArgs) Kind() string { return "personal_key_expiry_scan" }

type deliveryArgs struct {
	ID uuid.UUID `json:"id"`
}

func (deliveryArgs) Kind() string { return "personal_key_expiry_delivery" }

type Worker struct {
	db       *sql.DB
	config   *config.Store
	sender   *notification.Manager
	inserter *river.Client[*sql.Tx]
}

func New(db *sql.DB, config *config.Store, sender *notification.Manager, inserter *river.Client[*sql.Tx]) *Worker {
	return &Worker{db: db, config: config, sender: sender, inserter: inserter}
}

func (w *Worker) Register(workers *river.Workers) {
	river.AddWorker(workers, river.WorkFunc(func(ctx context.Context, _ *river.Job[scanArgs]) error {
		if err := w.Scan(ctx); err != nil {
			return errors.New("personal key expiry scan failed")
		}
		return nil
	}))
	river.AddWorker(workers, river.WorkFunc(func(ctx context.Context, j *river.Job[deliveryArgs]) error {
		return w.deliver(ctx, j.Args.ID)
	}))
}

func (w *Worker) Start(client *river.Client[pgx.Tx]) error {
	if err := client.Queues().Add(queue, river.QueueConfig{MaxWorkers: 4}); err != nil {
		return err
	}
	client.PeriodicJobs().Add(river.NewPeriodicJob(river.PeriodicInterval(keyexpiry.ScanInterval), func() (river.JobArgs, *river.InsertOpts) {
		return scanArgs{}, &river.InsertOpts{Queue: queue, Priority: 1, MaxAttempts: 1}
	}, &river.PeriodicJobOpts{RunOnStart: true}))
	return nil
}

func (w *Worker) currentPolicy(ctx context.Context, tx *sql.Tx) (config.Config, expiryrecipient.Policy, error) {
	cfg, err := w.config.ReadCurrent(ctx, tx)
	if err != nil {
		return config.Config{}, expiryrecipient.Policy{}, err
	}
	policy, err := expiryrecipient.NewPolicy(cfg.IntegrationKeyExpiry.AllowedEmailDomains)
	return cfg, policy, err
}

func ready(cfg config.Config) bool {
	return email.ExpirySMTPReady(cfg) && email.PersonalKeyProfileURL(cfg) != ""
}

type admission struct {
	msg     nfymsg.PersonalKeyExpiry
	cfg     config.Config
	wait    time.Duration
	sendBy  time.Time
	attempt int
}

func (w *Worker) deliver(ctx context.Context, id uuid.UUID) error {
	result, err := w.admit(ctx, id)
	if err != nil {
		return errors.New("personal key expiry admission failed")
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

	var state string
	switch {
	case sendErr == nil:
		state = "sent"
	case errors.Is(sendErr, nfymsg.ExpirySMTPPermanent):
		state = "permanent_failure"
	case result.attempt < keyexpiry.MaxAttempts:
		return river.JobSnooze(keyexpiry.RetryDelay(result.attempt))
	case errors.Is(sendErr, nfymsg.ExpirySMTPUncertain):
		state = "uncertain"
	default:
		state = "exhausted"
	}
	if _, err := w.db.ExecContext(ctx, `UPDATE personal_key_expiry_reminders SET state=$2
		WHERE id=$1 AND state='queued' AND attempts=$3`, id, state, result.attempt); err != nil {
		return errors.New("personal key expiry result persistence failed")
	}
	return nil
}

func (w *Worker) admit(ctx context.Context, id uuid.UUID) (admission, error) {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return admission{}, err
	}
	defer sqlutil.Rollback(ctx, "personal key expiry admission", tx)
	if _, err := tx.ExecContext(ctx, "LOCK TABLE config IN ROW SHARE MODE"); err != nil {
		return admission{}, err
	}
	var keyID uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT key_id FROM personal_key_expiry_reminders WHERE id=$1 AND state='queued'`, id).Scan(&keyID)
	if errors.Is(err, sql.ErrNoRows) {
		return admission{}, nil
	}
	if err != nil {
		return admission{}, err
	}
	key, err := personal.LockExpiryTarget(ctx, tx, keyID, false)
	if errors.Is(err, sql.ErrNoRows) {
		return admission{}, nil
	}
	if err != nil {
		return admission{}, err
	}

	var phase, attempts int
	var digest []byte
	var next sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT stage,destination_digest,attempts,next_attempt_at
		FROM personal_key_expiry_reminders WHERE id=$1 AND state='queued' FOR UPDATE`, id).Scan(&phase, &digest, &attempts, &next)
	if errors.Is(err, sql.ErrNoRows) {
		return admission{}, nil
	}
	if err != nil {
		return admission{}, err
	}
	stage, end := keyexpiry.Stage(key.Expires, key.Observed)
	switch {
	case !key.Current || stage != phase:
		return finish(ctx, tx, id, "expired")
	case next.Valid && key.Observed.Before(next.Time):
		return admission{wait: min(end.Sub(key.Observed), next.Time.Sub(key.Observed))}, nil
	case attempts >= keyexpiry.MaxAttempts:
		return finish(ctx, tx, id, "uncertain")
	}

	cfg, policy, err := w.currentPolicy(ctx, tx)
	if err != nil {
		return admission{}, err
	}
	wait := admission{wait: min(keyexpiry.ScanInterval, end.Sub(key.Observed))}
	if !ready(cfg) {
		return wait, nil
	}

	var address string
	err = eachEmail(ctx, tx, key.Owner, policy, true, func(candidate string) bool {
		if destinationDigest(key.ID, candidate) == [32]byte(digest) {
			address = candidate
		}
		return address != ""
	})
	if err != nil {
		return admission{}, err
	}
	if address == "" {
		return wait, nil
	}
	started := time.Now()
	var observed time.Time
	if err := tx.QueryRowContext(ctx, "SELECT public.personal_key_clock()").Scan(&observed); err != nil {
		return admission{}, err
	}
	if current, _ := keyexpiry.Stage(key.Expires, observed); current != phase || observed.Before(key.Created) {
		return admission{wait: time.Millisecond}, nil
	}
	sendFor := min(keyexpiry.SendTimeout, end.Sub(observed))
	attempts++
	nextAttempt := observed.Add(keyexpiry.RetryDelay(attempts))
	if _, err := tx.ExecContext(ctx, `UPDATE personal_key_expiry_reminders SET attempts=$2,next_attempt_at=$3
		WHERE id=$1`, id, attempts, nextAttempt); err != nil {
		return admission{}, err
	}
	if err := tx.Commit(); err != nil {
		return admission{}, err
	}
	return admission{
		cfg: cfg, sendBy: started.Add(sendFor), attempt: attempts,
		msg: nfymsg.PersonalKeyExpiry{
			Base: nfymsg.Base{ID: id.String(), Dest: email.NewEmailDest(address)}, ExpiresAt: key.Expires, Stage: phase,
		},
	}, nil
}

func finish(ctx context.Context, tx *sql.Tx, id uuid.UUID, state string) (admission, error) {
	if _, err := tx.ExecContext(ctx, "UPDATE personal_key_expiry_reminders SET state=$2 WHERE id=$1", id, state); err != nil {
		return admission{}, err
	}
	return admission{}, tx.Commit()
}
