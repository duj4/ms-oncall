// Package riverlife observes cancellations at the database boundary, before
// River converts some errors to strings. It never changes a database result.
package riverlife

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river/riverdriver"
	"github.com/riverqueue/river/rivershared/startstop"
	"github.com/riverqueue/river/rivertype"
	"github.com/target/goalert/internal/workgroup"
	"github.com/target/goalert/util/sqlutil"
)

type generationKey struct{}

type generation struct {
	run      context.Context
	ui       bool
	stopping atomic.Bool
	retired  atomic.Bool
	read     atomic.Pointer[canceledRead]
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
	if g.retired.Load() || ctx.Err() != context.Canceled || g.run.Err() == context.DeadlineExceeded {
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

// Retire invalidates even observations that never reached a logger.
// Called after the corresponding services have joined.
func Retire(ctx context.Context) {
	if g := owner(ctx); g != nil {
		g.retired.Store(true)
		g.read.Store(nil)
		g.pending.Clear()
	}
}

func (g *generation) discard(ctx context.Context) {
	if g == nil {
		return
	}
	if g.ui {
		g.read.Store(nil)
	} else if reflect.TypeOf(ctx).Kind() == reflect.Pointer {
		g.pending.Delete(ctx)
	}
}

type observation struct {
	message string
	err     error
}

func (g *generation) observe(ctx context.Context, message string, err error) {
	g.discard(ctx)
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
	g := owner(ctx)
	g.discard(ctx)
	tx, err := e.Executor.Begin(ctx)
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
	owner(ctx).discard(ctx)
	result, err := t.ExecutorTx.JobCountByAllStates(ctx, p)
	return result, readError(ctx, err, readCount)
}

func (t transaction) Commit(ctx context.Context) error {
	owner(ctx).discard(ctx)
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
		read := &canceledRead{g, stage, err}
		g.read.Store(read)
		return read
	}
	return err
}

// The pinned UI has one synchronous QueryCacher per service. It queries
// with a child timeout context and logs with the parent service context.
const queryFailed = "querycacher.QueryCacher[rivertype.JobState]int]: Error running query"

var fmtWrap = reflect.TypeOf(fmt.Errorf("%w", context.Canceled))

// Handler retains the observation boundary even for bound or grouped records.
// Calls also protects the application sink from detached River job watchers.
type Handler struct {
	slog.Handler
	Calls *workgroup.Group
	bound bool
}

func (h Handler) enter() bool { return h.Calls == nil || h.Calls.Begin() }
func (h Handler) leave() {
	if h.Calls != nil {
		h.Calls.Done()
	}
}

func (h Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if !h.enter() {
		return slog.DiscardHandler
	}
	defer h.leave()
	h.bound = true
	h.Handler = h.Handler.WithAttrs(attrs)
	return h
}

func (h Handler) WithGroup(name string) slog.Handler {
	if !h.enter() {
		return slog.DiscardHandler
	}
	defer h.leave()
	h.bound = true
	h.Handler = h.Handler.WithGroup(name)
	return h
}

func (h Handler) Enabled(ctx context.Context, level slog.Level) bool {
	if !h.enter() {
		return false
	}
	defer h.leave()
	if !h.Handler.Enabled(ctx, level) {
		owner(ctx).discard(ctx)
		return false
	}
	return true
}

func (h Handler) Handle(ctx context.Context, r slog.Record) error {
	if !h.enter() {
		return nil
	}
	defer h.leave()
	if g := owner(ctx); g != nil {
		// Consume before checking the shape. A mismatch, even a bound
		// field or a wrong level, cannot authorize the next log call.
		var o observation
		var read *canceledRead
		if g.ui {
			read = g.read.Swap(nil)
		} else if reflect.TypeOf(ctx).Kind() == reflect.Pointer {
			value, _ := g.pending.LoadAndDelete(ctx)
			o, _ = value.(observation)
		}
		if !h.bound && r.Level == slog.LevelError && r.NumAttrs() == 1 && g.canceled(ctx) {
			r.Attrs(func(a slog.Attr) bool {
				if (o.matches(r.Message, a) || read.matches(g, r.Message, a)) && h.Handler.Enabled(ctx, slog.LevelInfo) {
					r.Level = slog.LevelInfo
				}
				return false
			})
		}
	}
	return h.Handler.Handle(ctx, r)
}

func (o observation) matches(message string, attr slog.Attr) bool {
	return o.err != nil && message == o.message && attr.Key == "error" && attr.Value.Kind() == slog.KindString && attr.Value.String() == o.err.Error()
}

func (read *canceledRead) matches(g *generation, message string, attr slog.Attr) bool {
	if read == nil || read.g != g || message != queryFailed || attr.Key != "err" {
		return false
	}
	err, _ := attr.Value.Any().(error)
	if read.stage == readCount {
		return err == read
	}
	// dbutil.WithTxV wraps BEGIN and COMMIT exactly once. A foreign
	// wrapper can present identical text and still carry a SQLSTATE.
	if reflect.TypeOf(err) != fmtWrap || errors.Unwrap(err) != read {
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
