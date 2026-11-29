package productaudit

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/target/goalert/permission"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/validation"
)

const FinishTimeout = 2 * time.Second

// Commit retains database/sql's original request cancellation semantics. A
// driver that ignores cancellation must not hold this resolver indefinitely.
// A timeout is an unknown observation, never permission to replay the write.
func Commit(ctx context.Context, tx *sql.Tx) (err error, finalized bool) {
	done := make(chan error, 1)
	go func() { done <- tx.Commit() }()
	timer := time.NewTimer(FinishTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		// database/sql can return these three errors before driver finalization.
		// All other Commit returns follow tx.close (including ErrBadConn's
		// synchronous connection discard). This is completion evidence, not
		// merely evidence that a Commit call was scheduled or attempted.
		return err, !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, sql.ErrTxDone)
	case <-ctx.Done():
		return ctx.Err(), false
	case <-timer.C:
		return context.DeadlineExceeded, false
	}
}

// A successful Conn.Close is the release barrier: it waits for the transaction
// to release its use of the owned connection before returning it to the pool.
// Neither Commit being attempted nor ErrTxDone provides this guarantee. In
// particular, automatic rollback may already own finalization and still be in
// the driver. ErrConnDone can race an automatic bad-connection close, so it is
// not accepted as a release barrier without separate evidence that a native
// Commit/Rollback call completed its synchronous finalization.
//
// Only this goroutine owns explicit cleanup. If a driver stalls forever, it may
// retain the connection and cleanup goroutine; the caller reports that gap in
// bounded time and does not start an independent append ahead of the barrier.
func Release(conn *sql.Conn, tx *sql.Tx, commitFinalized bool) (rollbackErr error, released bool) {
	if conn == nil {
		return nil, true
	}
	type terminal struct{ rollback, close error }
	done := make(chan terminal, 1)
	go func() {
		var rb error
		if tx != nil {
			rb = tx.Rollback()
		}
		done <- terminal{rb, conn.Close()}
	}()
	timer := time.NewTimer(FinishTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		// Rollback's only early return is ErrTxDone. Any other return follows
		// synchronous tx.close, even when the driver reports rollback failure.
		// Resource release does not upgrade that failure to confirmed rollback.
		finalized := commitFinalized || tx == nil || !errors.Is(r.rollback, sql.ErrTxDone)
		return r.rollback, r.close == nil || errors.Is(r.close, sql.ErrConnDone) && finalized
	case <-timer.C:
		return context.DeadlineExceeded, false
	}
}

func RecordFailure(db *sql.DB, e Event) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return false
	}
	done := make(chan bool, 1)
	go func() {
		var tx *sql.Tx
		var finalized, committed bool
		defer func() {
			_, released := Release(conn, tx, finalized)
			done <- released && committed
		}()
		var err error
		tx, err = conn.BeginTx(ctx, nil)
		if err != nil || Append(ctx, tx, e) != nil {
			return
		}
		err, finalized = Commit(ctx, tx)
		committed = err == nil
	}()
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	}
}

// Attempt owns a business connection. History writers can append their success
// fact in that transaction and use the same correlation for an observation if
// the attempt fails.
type Attempt struct {
	ctx   context.Context
	db    *sql.DB
	event Event

	conn                 *sql.Conn
	tx                   *sql.Tx
	attempted, finalized bool
}

func NewAttempt(ctx context.Context, db *sql.DB, event Event) *Attempt {
	return &Attempt{ctx: ctx, db: db, event: event}
}

func (a *Attempt) Actor(actor Actor) {
	a.event.Actor = actor
}

// ObserveTarget attaches a value snapshot from the synchronous operation owner.
// Callers must exclude identities allocated in the business transaction.
func (a *Attempt) ObserveTarget(target Target) {
	a.event.Target = target
}

func (a *Attempt) Begin() (*sql.Tx, error) {
	var err error
	a.conn, err = a.db.Conn(a.ctx)
	if err != nil {
		return nil, err
	}
	a.tx, err = a.conn.BeginTx(a.ctx, nil)
	return a.tx, err
}

func (a *Attempt) Commit() error {
	a.attempted = true
	var err error
	err, a.finalized = Commit(a.ctx, a.tx)
	return err
}

func (a *Attempt) Finish(operationErr error) error {
	rb, released := Release(a.conn, a.tx, a.finalized)
	if a.attempted && operationErr == nil && released {
		return nil
	}
	e := a.event
	clean := log.WithFields(log.FromContext(a.ctx).BackgroundContext(), log.Fields{
		"AuditOperation": string(e.Operation), "AuditRequestID": e.RequestID.String(), "AuditAttemptID": e.AttemptID.String(),
	})
	if a.attempted && operationErr == nil {
		log.Logf(clean, "Product audit committed; resource release unconfirmed.")
		return nil
	}
	if operationErr == nil {
		// For panics/Goexit the deferred caller still owns cleanup.
		operationErr = errors.New("product mutation interrupted")
	}
	switch {
	case a.attempted:
		e.Outcome, e.Reason = CommitOutcome(operationErr)
		if e.Outcome == "commit_unknown" {
			operationErr = ErrCommitUnknown
		}
	case a.tx != nil && rb != nil:
		e.Outcome, e.Reason = "rollback_unconfirmed", "rollback_unconfirmed"
	case permission.IsPermissionError(operationErr):
		e.Outcome, e.Reason = "denied", "authority_denied"
	case validation.IsClientError(operationErr), errors.Is(operationErr, sql.ErrNoRows):
		e.Outcome, e.Reason = "validation_failed", "invalid_fields"
	case errors.Is(operationErr, ErrUnavailable):
		e.Outcome, e.Reason = "tx_failed", "audit_write_failed"
	case a.tx == nil:
		e.Outcome, e.Reason = "tx_failed", "begin_failed"
	default:
		e.Outcome, e.Reason = "tx_failed", "write_failed"
	}
	if e.Operation != "" && (!released || !RecordFailure(a.db, e)) {
		log.Log(log.WithField(clean, "AuditFault", "failure_persistence_unavailable"), ErrUnavailable)
		return errors.Join(operationErr, ErrUnavailable)
	}
	return operationErr
}
