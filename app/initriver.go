package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverdatabasesql"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"riverqueue.com/riverui"

	"github.com/target/goalert/internal/riverlife"
)

type riverErrs struct {
	Logger *slog.Logger
}

func (r *riverErrs) HandleError(ctx context.Context, job *rivertype.JobRow, err error) *river.ErrorHandlerResult {
	r.Logger.ErrorContext(ctx, "Job returned error.",
		"job.queue", job.Queue,
		"job.id", job.ID,
		"job.kind", job.Kind,
		"err", err,
	)

	return nil
}

func (r *riverErrs) HandlePanic(ctx context.Context, job *rivertype.JobRow, panicVal any, trace string) *river.ErrorHandlerResult {
	r.Logger.ErrorContext(ctx, "Job panicked.",
		"job.queue", job.Queue,
		"job.id", job.ID,
		"job.kind", job.Kind,
		"panic", panicVal,
		"trace", trace,
	)

	return nil
}

type workerMiddlewareFunc func(context.Context, func(ctx context.Context) error) error

func (w workerMiddlewareFunc) Work(ctx context.Context, job *rivertype.JobRow, doInner func(ctx context.Context) error) error {
	return w(ctx, doInner)
}
func (workerMiddlewareFunc) IsMiddleware() bool { return true }

type timeGen struct {
	pgx *pgxpool.Pool
}

func (t *timeGen) Now() time.Time {
	var now time.Time
	// River exposes a clock without a context parameter. Never substitute
	// wall time for mock database time or permit an unbounded clock query.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := t.pgx.QueryRow(ctx, "SELECT NOW() AT TIME ZONE 'UTC'").Scan(&now)
	if err != nil {
		panic("failed to get current time from database (details withheld)")
	}
	return now
}

func (t *timeGen) NowOrNil() *time.Time {
	now := t.Now()
	return &now
}

func (app *App) initRiver(ctx context.Context) error {
	app.RiverWorkers = river.NewWorkers()
	var testCfg river.TestConfig
	if app.cfg.ForceRiverDBTime {
		// used during smoke tests to pickup mock DB time changes
		testCfg.Time = &timeGen{pgx: app.pgx}
	}

	var err error
	app.River, err = river.NewClient(riverlife.Driver{Driver: riverpgxv5.New(app.pgx)}, &river.Config{
		Logger:  slog.New(riverlife.Handler{Calls: &app.riverLogs, Handler: app.Logger.With("module", "river").Handler()}),
		Workers: app.RiverWorkers,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 100},
		},
		RescueStuckJobsAfter: 5 * time.Minute,
		Middleware: []rivertype.Middleware{
			workerMiddlewareFunc(func(ctx context.Context, doInner func(ctx context.Context) error) error {
				// Ensure config is set in the context for all workers.
				return doInner(app.ConfigStore.Config().Context(ctx))
			}),
		},
		Test: testCfg,
		ErrorHandler: &riverErrs{
			// The error handler logger is used differently than the main logger, so it should be separate, and doesn't need the wrapper.
			Logger: app.Logger.With("module", "river"),
		},
	})
	if err != nil {
		return err
	}

	app.RiverDBSQL, err = river.NewClient(riverdatabasesql.New(app.db), &river.Config{
		Logger:   slog.New(app.Logger.With("module", "river_dbsql").Handler()),
		PollOnly: true, // don't consume a connection trying to poll, since this client has no workers
	})
	if err != nil {
		return err
	}

	app.ui = &uiServices{Bundle: riverui.NewEndpoints(app.River, nil)}
	opts := &riverui.HandlerOpts{
		Prefix:    "/admin/riverui",
		Endpoints: app.ui,
		Logger:    slog.New(riverlife.Handler{Calls: &app.riverLogs, Handler: app.Logger.With("module", "riverui").Handler()}),
	}
	app.RiverUI, err = riverui.NewHandler(opts)
	if err != nil {
		return err
	}

	return nil
}
