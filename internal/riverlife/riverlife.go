// Package riverlife observes cancellations at the database boundary, before
// River converts some errors to strings. It never changes a database result.
package riverlife

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river/riverdriver"
	"github.com/riverqueue/river/rivershared/startstop"
	"github.com/riverqueue/river/rivertype"
	"github.com/target/goalert/util/sqlutil"
)

type generationKey struct{}

type generation struct {
	run      context.Context
	ui       bool
	stopping atomic.Bool
	pending  sync.Map // exact operation context -> observation
}

// EngineRun scopes observations to one Start. Mark stopping before Stop
// cancels fetch. Leadership changes alone do not establish an Engine stop.
func EngineRun(ctx context.Context) (run context.Context, stopping func()) {
	g := &generation{run: ctx}
	return context.WithValue(ctx, generationKey{}, g), func() { g.stopping.Store(true) }
}

// UIRun scopes background reads separately from requests and workers.
func UIRun(ctx context.Context) context.Context {
	return context.WithValue(ctx, generationKey{}, &generation{run: ctx, ui: true})
}

func owner(ctx context.Context) *generation {
	g, _ := ctx.Value(generationKey{}).(*generation)
	return g
}

func (g *generation) canceled(ctx context.Context) bool {
	if ctx.Err() != context.Canceled || g.run.Err() == context.DeadlineExceeded {
		return false
	}
	switch context.Cause(ctx) {
	case context.Canceled:
		return context.Cause(g.run) == context.Canceled
	case startstop.ErrStop:
		return !g.ui && g.stopping.Load()
	}
	return false
}

const (
	begin  = "maintenance.PeriodicJobEnqueuer: Error starting transaction"
	commit = "maintenance.PeriodicJobEnqueuer: Error committing transaction"
)

type observation struct {
	message string
	err     error
}

func (g *generation) observe(ctx context.Context, message string, err error) {
	// Done may be Go's shared, already-closed channel. Key by the
	// specific operation instead. The pinned enqueuer uses a timer context.
	if !g.canceled(ctx) || reflect.TypeOf(ctx).Kind() != reflect.Pointer {
		return
	}
	if sqlutil.CanceledBeforeSend(err) || (message == begin && err == context.Canceled) {
		g.pending.Store(ctx, observation{message, err})
	}
}

// Driver decorates the pinned pgx driver via River's public executor API.
type Driver struct{ riverdriver.Driver[pgx.Tx] }

type executor struct{ riverdriver.Executor }
type transaction struct{ riverdriver.ExecutorTx }

func (d Driver) GetExecutor() riverdriver.Executor {
	return executor{d.Driver.GetExecutor()}
}

func (d Driver) UnwrapTx(tx riverdriver.ExecutorTx) pgx.Tx {
	if t, ok := tx.(transaction); ok {
		tx = t.ExecutorTx
	}
	return d.Driver.UnwrapTx(tx)
}

func (d Driver) UnwrapExecutor(tx pgx.Tx) riverdriver.ExecutorTx {
	return transaction{d.Driver.UnwrapExecutor(tx)}
}

func (e executor) Begin(ctx context.Context) (riverdriver.ExecutorTx, error) {
	tx, err := e.Executor.Begin(ctx)
	g := owner(ctx)
	if g == nil {
		return tx, err
	}
	if err != nil {
		if g.ui {
			return nil, readError(ctx, err, readBegin)
		}
		g.observe(ctx, begin, err)
		return nil, err
	}
	return transaction{tx}, nil
}

func (t transaction) JobCountByAllStates(ctx context.Context, p *riverdriver.JobCountByAllStatesParams) (map[rivertype.JobState]int, error) {
	result, err := t.ExecutorTx.JobCountByAllStates(ctx, p)
	return result, readError(ctx, err, readCount)
}

func (t transaction) Commit(ctx context.Context) error {
	err := t.ExecutorTx.Commit(ctx)
	if g := owner(ctx); err != nil && g != nil {
		if g.ui {
			return readError(ctx, err, readCommit)
		}
		// Once COMMIT could have reached PostgreSQL, even a bare
		// context.Canceled is ambiguous. Never retry or downgrade it.
		g.observe(ctx, commit, err)
	}
	return err
}

type readStage uint8

const (
	readBegin readStage = iota
	readCount
	readCommit
)

type canceledRead struct {
	g     *generation
	stage readStage
	error
}

func (e *canceledRead) Unwrap() error { return e.error }

func readError(ctx context.Context, err error, stage readStage) error {
	if g := owner(ctx); err != nil && g != nil && g.ui && g.canceled(ctx) &&
		((stage != readCommit && err == context.Canceled) || sqlutil.CanceledBeforeSend(err)) {
		return &canceledRead{g, stage, err}
	}
	return err
}

// Handler accepts only a single, unbound error attribute. WithAttrs and
// WithGroup deliberately return the underlying handler: inherited fields
// or a different record shape require preserving the original severity.
type Handler struct{ slog.Handler }

func (h Handler) Handle(ctx context.Context, r slog.Record) error {
	if g := owner(ctx); g != nil && r.Level == slog.LevelError && r.NumAttrs() == 1 && g.canceled(ctx) {
		r.Attrs(func(a slog.Attr) bool {
			if g.matches(ctx, r.Message, a) && h.Enabled(ctx, slog.LevelInfo) {
				r.Level = slog.LevelInfo
			}
			return false
		})
	}
	return h.Handler.Handle(ctx, r)
}

func (g *generation) matches(ctx context.Context, message string, attr slog.Attr) bool {
	if g.ui {
		if attr.Key != "err" {
			return false
		}
		err, _ := attr.Value.Any().(error)
		// dbutil.WithTxV wraps BEGIN and COMMIT once. Count errors pass through.
		if read, ok := err.(*canceledRead); ok {
			return read.g == g && read.stage == readCount
		}
		read, ok := errors.Unwrap(err).(*canceledRead)
		if !ok || read.g != g {
			return false
		}
		switch read.stage {
		case readBegin:
			return err.Error() == "error beginning transaction: "+read.Error()
		case readCommit:
			return err.Error() == "error committing transaction: "+read.Error()
		}
		return false
	}
	// River 0.39 insertBatch logs synchronously with the very same
	// timeout context it gave Begin/Commit. Consume at most one matching
	// observation. Text alone, a sibling operation or another generation
	// cannot authorize a downgrade.
	if attr.Key != "error" || attr.Value.Kind() != slog.KindString || reflect.TypeOf(ctx).Kind() != reflect.Pointer {
		return false
	}
	value, ok := g.pending.LoadAndDelete(ctx)
	if !ok {
		return false
	}
	o := value.(observation)
	return message == o.message && attr.Value.String() == o.err.Error()
}
