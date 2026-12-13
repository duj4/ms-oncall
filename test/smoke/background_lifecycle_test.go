package smoke

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
	"github.com/target/goalert/test/smoke/harness"
)

// Use a separate gate for each application. Only test instrumentation depends
// on the call site in the locked dependency. A missing site fails the test.
type queryGate struct {
	before     func(context.Context, *pgx.Conn) error
	expected   func(context.Context, queryReport) bool
	target     atomic.Pointer[queryTarget]
	consumed   sync.Map
	batches    sync.Map
	unexpected atomic.Int32
	ui         bool
	holdReply  bool
	sql        string
	timer      bool
	notBefore  time.Time
	armed      atomic.Bool
	entry      chan uint32
	end        chan error
	release    chan struct{}
	logs       chan queryReport
}

type queryTarget struct {
	ctx   context.Context
	fault *pgconn.PgError
}

type queryReport struct {
	level    slog.Level
	message  string
	code     string
	canceled bool
}

func newQueryGate(t *testing.T, sql string) *queryGate {
	t.Helper()
	g := &queryGate{sql: sql, entry: make(chan uint32, 1), end: make(chan error, 1),
		release: make(chan struct{}), logs: make(chan queryReport, 8)}
	// Register before the fixture so this check also covers its cleanup
	// and any replacement backend reusing the same log sink.
	t.Cleanup(func() {
		require.Zero(t, g.unexpected.Load(), "unexpected background errors")
	})
	return g
}

type queryKey struct{}

type tracedQuery struct {
	gate *queryGate
	ctx  context.Context
}

func (g *queryGate) TraceQueryStart(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	recordBegin := g.sql == "raw_job_data" && strings.EqualFold(d.SQL, "begin")
	if !g.armed.Load() || time.Now().Before(g.notBefore) || (!recordBegin && !strings.Contains(strings.ToLower(d.SQL), g.sql)) {
		return ctx
	}
	var stack [48]uintptr
	n := runtime.Callers(2, stack[:])
	frames := runtime.CallersFrames(stack[:n])
	var target, tick bool
	for {
		f, more := frames.Next()
		if g.ui {
			target = target || strings.HasSuffix(f.File, "/query_cacher.go")
		} else if strings.HasSuffix(f.File, "/periodic_job_enqueuer.go") {
			target = target || strings.HasSuffix(f.Function, ".insertBatch")
			// River v0.39: timer.C calls insertBatch at 491, RunOnStart at 433.
			tick = tick || f.Line == 491
		}
		if !more {
			break
		}
	}
	if !target || tick != g.timer {
		return ctx
	}
	// INSERT adds a schema value to the context. Capture the original
	// batch context at BEGIN on this same, exclusively held connection.
	if recordBegin {
		g.batches.Store(c, ctx)
		return ctx
	}
	if !g.armed.CompareAndSwap(true, false) {
		return ctx
	}
	if g.before != nil {
		if err := g.before(ctx, c); err != nil {
			g.end <- err
			return ctx
		}
	}
	g.entry <- c.PgConn().PID()
	select {
	case <-ctx.Done():
	case <-g.release:
	case <-time.After(15 * time.Second):
		g.end <- errors.New("query gate timed out")
		return ctx
	}
	batch := ctx
	if g.sql == "raw_job_data" {
		v, _ := g.batches.LoadAndDelete(c)
		batch, _ = v.(context.Context)
	}
	return context.WithValue(ctx, queryKey{}, tracedQuery{g, batch})
}

func (g *queryGate) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if q, ok := ctx.Value(queryKey{}).(tracedQuery); ok && q.gate == g {
		target := &queryTarget{ctx: q.ctx}
		errors.As(d.Err, &target.fault)
		g.target.CompareAndSwap(nil, target)
		g.end <- d.Err
	}
}

// A fault belongs to one traced query. The UI passes the actual PG
// error through, while River reports synchronously on the batch context.
func (g *queryGate) claim(ctx context.Context, r slog.Record, rep queryReport, fault *pgconn.PgError) bool {
	target := g.target.Load()
	if target == nil || g.expected == nil || r.Level != slog.LevelError {
		return false
	}
	if g.ui {
		if fault == nil || target.fault != fault || r.NumAttrs() != 1 {
			return false
		}
	} else if ctx != target.ctx || (r.Message == periodicInsert && r.NumAttrs() != 2) || (r.Message == periodicCommit && r.NumAttrs() != 1) {
		return false
	}
	if !g.expected(ctx, rep) {
		return false
	}
	_, duplicate := g.consumed.LoadOrStore(r.Message, struct{}{})
	return !duplicate
}

type queryLogger struct {
	slog.Handler
	g *queryGate
}

func (l queryLogger) WithAttrs(a []slog.Attr) slog.Handler {
	return queryLogger{l.Handler.WithAttrs(a), l.g}
}
func (l queryLogger) WithGroup(s string) slog.Handler {
	return queryLogger{l.Handler.WithGroup(s), l.g}
}
func (l queryLogger) Handle(ctx context.Context, r slog.Record) error {
	frame, _ := runtime.CallersFrames([]uintptr{r.PC}).Next()
	if strings.HasSuffix(frame.File, "/query_cacher.go") || strings.HasSuffix(frame.File, "/periodic_job_enqueuer.go") {
		var expected bool
		r.Attrs(func(a slog.Attr) bool {
			if a.Key != "err" && a.Key != "error" {
				return true
			}
			rep := queryReport{level: r.Level, message: r.Message, canceled: ctx.Err() == context.Canceled}
			var e *pgconn.PgError
			err, _ := a.Value.Any().(error)
			if errors.As(err, &e) {
				rep.code = e.Code
			}
			expected = l.g.claim(ctx, r, rep, e)
			select {
			case l.g.logs <- rep:
			default:
				panic("unexpected number of background errors")
			}
			return true
		})
		// An injected fault has its own sink and mandatory assertions.
		// All unrelated errors continue through the Harness watcher.
		if expected {
			return nil
		}
		if r.Level >= slog.LevelError {
			l.g.unexpected.Add(1)
		}
	}
	return l.Handler.Handle(ctx, r)
}

func (g *queryGate) start(h *harness.Harness, configure func(*app.Config)) {
	var tracer pgx.QueryTracer = g
	if g.holdReply {
		tracer = harness.CommitReplyTracer{QueryTracer: g}
	}
	h.StartWithQueryTracer(tracer, func(c *app.Config) {
		configure(c)
		c.Logger = slog.New(queryLogger{c.Logger.Handler(), g})
	})
}

func receiveBackground[T any](t *testing.T, ch <-chan T, timeout time.Duration) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatal("background operation did not reach the expected boundary")
	}
	var zero T
	return zero
}

const (
	periodicScans = "SELECT count(*) FROM river_job WHERE kind IN ('personal_key_expiry_scan','integration_key_expiry_scan')"
	expiryJobs    = "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery'"
	expirySent    = "SELECT count(*) FROM personal_key_expiry_reminders WHERE state='sent' AND attempts=1"
)

func periodicFixture(t *testing.T, g *queryGate) personalExpiryFixture {
	t.Helper()
	harness.RequireDatabase(t)
	f := personalWithExpiry(t, personalWithClock(t, s2WithStart(t, nil, g.start)))
	a := f.h.App()
	// Finish an empty generation to isolate the fixture from startup.
	baseline := f.count(t, periodicScans)
	require.NoError(t, a.Engine.Resume(f.ctx))
	f.waitCount(t, baseline+2, periodicScans+" AND state='completed'")
	require.NoError(t, a.Engine.Pause(f.ctx))
	receiveBackground(t, a.River.Stopped(), time.Second)
	for len(g.logs) > 0 {
		rep := <-g.logs
		t.Logf("fixture record %s %s", rep.level, rep.message)
		require.Equal(t, slog.LevelInfo, rep.level)
		require.True(t, rep.canceled)
	}
	return f
}

func addExpiryKey(t *testing.T, f personalExpiryFixture) {
	t.Helper()
	f.addEmail(t, "om", "owner@example.test", false, false)
	seven := 7
	f.issue(t, "om", &seven)
	require.Zero(t, f.count(t, expiryJobs))
}

func verifyRecovery(t *testing.T, f personalExpiryFixture, scans int) {
	t.Helper()
	a := f.h.App()
	old := a.River.Stopped()
	require.NoError(t, a.Engine.Resume(f.ctx))
	require.NotEqual(t, old, a.River.Stopped())
	f.waitCount(t, scans+2, periodicScans+" AND state='completed'")
	f.waitCount(t, 1, expirySent)
	f.h.SMTP().ExpectMessage("owner@example.test", "Personal GraphQL API key expiry reminder")
	f.waitCount(t, 1, expiryJobs+" AND state='completed'")
	require.NoError(t, a.Engine.Pause(f.ctx))
	receiveBackground(t, a.River.Stopped(), time.Second)
	require.Equal(t, 1, f.count(t, expiryJobs))
	require.Equal(t, 1, f.count(t, expirySent))
	require.Equal(t, scans+2, f.count(t, periodicScans))
	for _, kind := range []string{"personal_key_expiry_scan", "integration_key_expiry_scan"} {
		require.Equal(t, scans/2+1, f.count(t, "SELECT count(*) FROM river_job WHERE kind=$1 AND state='completed'", kind))
	}
	require.Equal(t, 7, f.count(t, `SELECT count(DISTINCT kind) FROM river_job
		WHERE (kind LIKE 'cleanup-manager-%' OR kind LIKE 'status-manager-%')
		AND metadata->>'periodic'='true' AND state='completed'`))
	f.h.SMTP().WaitAndAssert()
	sink, err := f.h.D08T1Sink()
	require.NoError(t, err)
	require.Equal(t, harness.D08SinkObservation{Read: 1, Total: 1}, sink)
	require.Equal(t, 1, f.count(t, `SELECT count(*) FROM river_job j JOIN personal_key_expiry_reminders r
	ON j.args->>'id'=r.id::text WHERE j.kind='personal_key_expiry_delivery' AND j.state='completed' AND r.state='sent' AND r.attempts=1`))
	t.Logf("stopped after recovery: %d completed scans, one completed delivery, one sent reminder, one accepted email", scans+2)
}

func TestRiverRunOnStartCancellation(t *testing.T) { checkPeriodic(t, "begin", false, false) }
func TestRiverPreCommitCancellation(t *testing.T)  { checkPeriodic(t, "commit", false, false) }
func TestRiverFiveMinuteCancellation(t *testing.T) { checkPeriodic(t, "begin", true, false) }

func TestRiverFiveMinuteDelivery(t *testing.T) { checkPeriodic(t, "begin", true, true) }

func checkPeriodic(t *testing.T, sql string, timer, release bool) {
	g := newQueryGate(t, sql)
	g.timer = timer
	f := periodicFixture(t, g)
	a := f.h.App()
	before := f.count(t, periodicScans)
	start := time.Now()
	wait := 20 * time.Second
	if timer {
		require.NoError(t, a.Engine.Resume(f.ctx))
		before += 2
		f.waitCount(t, before, periodicScans+" AND state='completed'")
		// The status worker also schedules once a minute.
		g.notBefore = start.Add(4*time.Minute + 45*time.Second)
		wait = 6 * time.Minute
	}
	addExpiryKey(t, f)
	g.armed.Store(true)
	if !timer {
		require.NoError(t, a.Engine.Resume(f.ctx))
	}
	stopped := a.River.Stopped()
	receiveBackground(t, g.entry, wait)
	if timer {
		require.Greater(t, time.Since(start), 4*time.Minute+45*time.Second)
	}
	t.Logf("periodic %s reached after %v (timer=%t)", sql, time.Since(start), timer)
	if release {
		close(g.release)
		require.NoError(t, receiveBackground(t, g.end, time.Second))
		f.waitCount(t, before+2, periodicScans+" AND state='completed'")
		f.waitCount(t, 1, expirySent)
		require.NoError(t, a.Engine.Pause(f.ctx))
		receiveBackground(t, stopped, time.Second)
		require.Len(t, g.logs, 0)
		verifyRecovery(t, f, before+2)
		return
	}
	require.NoError(t, a.Engine.Pause(f.ctx))
	receiveBackground(t, stopped, time.Second)
	err := receiveBackground(t, g.end, time.Second)
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, pgconn.SafeToRetry(err))
	rep := receiveBackground(t, g.logs, time.Second)
	require.True(t, rep.canceled)
	require.Equal(t, slog.LevelInfo, rep.level, rep.message)
	if sql == "commit" {
		require.Equal(t, periodicCommit, rep.message)
	} else {
		require.Equal(t, "maintenance.PeriodicJobEnqueuer: Error starting transaction", rep.message)
	}
	t.Logf("target record %s %s", rep.level, rep.message)
	require.Len(t, g.logs, 0)
	require.Equal(t, before, f.count(t, periodicScans))
	require.Zero(t, f.count(t, expiryJobs))
	require.Zero(t, f.count(t, expirySent))
	t.Logf("after Pause: no new scan, delivery or reminder, %s", rep.level)
	verifyRecovery(t, f, before)
}

func waitDatabaseLock(t *testing.T, h *harness.Harness, pid uint32) {
	t.Helper()
	db, err := h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	require.Eventually(t, func() bool {
		var blocked bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity
			WHERE datname=current_database() AND pid=$1 AND wait_event_type='Lock'
			AND cardinality(pg_blocking_pids(pid))>0)`, pid).Scan(&blocked)
		return err == nil && blocked
	}, 3*time.Second, 10*time.Millisecond)
}

func TestRiverUIBeginCancellation(t *testing.T)      { checkUIStop(t, "begin", false, false, false) }
func TestRiverUIPreCommitCancellation(t *testing.T)  { checkUIStop(t, "commit", false, false, false) }
func TestRiverUISelectCancellation(t *testing.T)     { checkUIStop(t, "river_job", false, false, false) }
func TestRiverUIInDatabaseCancellation(t *testing.T) { checkUIStop(t, "river_job", true, false, false) }
func TestRiverUILockFailure(t *testing.T)            { checkUIStop(t, "river_job", true, true, false) }
func TestRiverUIDelayedFailure(t *testing.T)         { checkUIStop(t, "river_job", true, true, true) }

func checkUIStop(t *testing.T, query string, entered, fault, delay bool) {
	h := harness.NewStoppedHarness(t, "", nil, "")
	defer h.Close()
	g := newQueryGate(t, query)
	g.ui = true
	holding := make(chan (<-chan struct{}), 1)
	releaseLog := make(chan struct{})
	if fault {
		g.before = func(ctx context.Context, c *pgx.Conn) error {
			_, err := c.PgConn().Exec(ctx, "SET LOCAL lock_timeout='900ms'").ReadAll()
			return err
		}
		g.expected = func(ctx context.Context, r queryReport) bool {
			if r.code != "55P03" || r.level != slog.LevelError || r.canceled {
				return false
			}
			if delay {
				holding <- ctx.Done()
				select {
				case <-releaseLog:
				case <-time.After(10 * time.Second):
					return false
				}
			}
			return true
		}
	}
	g.armed.Store(true)
	g.start(h, func(c *app.Config) { c.APIOnly = true })
	a := h.App()
	pid := receiveBackground(t, g.entry, 22*time.Second)
	var unlock func()
	if entered {
		db, err := h.OutboundIsolationDB()
		require.NoError(t, err)
		defer db.Close()
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(t.Context(), "LOCK TABLE river_job IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)
		unlock = func() { require.NoError(t, tx.Rollback()) }
		close(g.release)
		waitDatabaseLock(t, h, pid)
	}
	if fault {
		err := receiveBackground(t, g.end, 4*time.Second)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "55P03", pgErr.Code)
		unlock()
		t.Log("PostgreSQL returned 55P03 before shutdown")
	}
	var stopping <-chan struct{}
	if delay {
		stopping = receiveBackground(t, holding, time.Second)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Shutdown(ctx) }()
	if delay {
		receiveBackground(t, stopping, 5*time.Second)
		select {
		case <-a.ShutdownDone():
			t.Fatal("shutdown completed before error report")
		case <-done:
			t.Fatal("shutdown returned before error report")
		default:
		}
		require.NoError(t, a.DB().PingContext(ctx))
		short, stop := context.WithCancel(ctx)
		stop()
		require.ErrorIs(t, a.Shutdown(short), context.Canceled)
		close(releaseLog)
	}
	if !fault {
		err := receiveBackground(t, g.end, 5*time.Second)
		if entered {
			unlock()
		} else {
			require.True(t, pgconn.SafeToRetry(err))
		}
		require.ErrorIs(t, err, context.Canceled)
	}
	require.NoError(t, receiveBackground(t, done, 15*time.Second))
	receiveBackground(t, a.ShutdownDone(), time.Second)
	require.NoError(t, a.Shutdown(ctx))
	rep := receiveBackground(t, g.logs, time.Second)
	if fault {
		require.Equal(t, slog.LevelError, rep.level)
		require.Equal(t, "55P03", rep.code)
		require.False(t, rep.canceled)
	} else {
		require.True(t, rep.canceled)
		require.Equal(t, slog.LevelInfo, rep.level)
	}
	require.Len(t, g.logs, 0)
	t.Logf("shutdown joined report level=%s code=%s delayed=%v", rep.level, rep.code, delay)
	// Reuse the same pool and log pipe with a fresh application and run
	// the normal notification and resource checks against a live Engine.
	h.RestartGoAlertWithAppCfgHook(func(c *app.Config) { c.APIOnly = false })
}

// Hold the actual COMMIT inside PostgreSQL after the client has sent it.
// Cancel the wait, then let the server commit. The same cancellation error
// as an interrupted read must remain an error with an ambiguous outcome.
func TestRiverCommitReplyLost(t *testing.T)  { interruptPeriodic(t, true) }
func TestRiverInterruptedWrite(t *testing.T) { interruptPeriodic(t, false) }

const (
	periodicInsert = "maintenance.PeriodicJobEnqueuer: Error inserting periodic jobs"
	periodicCommit = "maintenance.PeriodicJobEnqueuer: Error committing transaction"
)

func interruptPeriodic(t *testing.T, commit bool) {
	sql := "raw_job_data"
	if commit {
		sql = "commit"
	}
	g := newQueryGate(t, sql)
	g.holdReply = commit
	var deadline <-chan struct{}
	var release func()
	if commit {
		g.before = func(_ context.Context, c *pgx.Conn) error {
			var err error
			deadline, release, err = harness.HoldCommitReply(c)
			return err
		}
	}
	g.expected = func(_ context.Context, r queryReport) bool {
		return r.level == slog.LevelError && (r.message == periodicCommit || (!commit && r.message == periodicInsert)) && r.canceled
	}
	f := periodicFixture(t, g)
	addExpiryKey(t, f)
	a := f.h.App()
	before := f.count(t, periodicScans)
	s2Exec(t, f.s2Fixture, `CREATE FUNCTION wait_for_commit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN PERFORM pg_advisory_xact_lock(18424); RETURN NEW; END $$`)
	if commit {
		s2Exec(t, f.s2Fixture, `CREATE CONSTRAINT TRIGGER delay_periodic_commit AFTER INSERT ON river_job
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind='personal_key_expiry_scan')
		EXECUTE FUNCTION wait_for_commit()`)
	} else {
		s2Exec(t, f.s2Fixture, `CREATE TRIGGER delay_periodic_write BEFORE INSERT ON river_job
		FOR EACH ROW WHEN (NEW.kind='personal_key_expiry_scan') EXECUTE FUNCTION wait_for_commit()`)
	}
	db, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	tx, err := db.BeginTx(f.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(f.ctx, "SELECT pg_advisory_xact_lock(18424)")
	require.NoError(t, err)
	g.armed.Store(true)
	require.NoError(t, a.Engine.Resume(f.ctx))
	pid := receiveBackground(t, g.entry, 15*time.Second)
	if commit {
		defer release()
	}
	close(g.release)
	waitDatabaseLock(t, f.h, pid)
	require.Equal(t, before, f.count(t, periodicScans))
	stop := make(chan error, 1)
	go func() { stop <- a.Engine.Pause(f.ctx) }()
	if commit {
		// pgx asynchronously sends a server cancellation after a failed
		// read. Keep that cancellation behind the server's actual commit.
		receiveBackground(t, deadline, 4*time.Second)
		require.NoError(t, tx.Rollback())
		f.waitCount(t, before+2, periodicScans)
		select {
		case <-g.end:
			t.Fatal("client returned before the reply was released")
		default:
		}
		release()
	}
	err = receiveBackground(t, g.end, 4*time.Second)
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, pgconn.SafeToRetry(err))
	if !commit {
		require.NoError(t, tx.Rollback())
	}
	require.NoError(t, receiveBackground(t, stop, 10*time.Second))
	receiveBackground(t, a.River.Stopped(), time.Second)
	if !commit {
		rep := receiveBackground(t, g.logs, time.Second)
		require.Equal(t, periodicInsert, rep.message)
		require.Equal(t, slog.LevelError, rep.level)
	}
	rep := receiveBackground(t, g.logs, time.Second)
	require.Equal(t, periodicCommit, rep.message)
	require.Equal(t, slog.LevelError, rep.level)
	require.Len(t, g.logs, 0)
	f.waitCount(t, 0, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid=$1", pid)
	if commit {
		before += 2
		t.Log("both scans durable before releasing COMMIT read, client cancellation remained ERROR")
	} else {
		t.Log("interrupted write and disconnected transaction remained ERROR")
	}
	require.Equal(t, before, f.count(t, periodicScans))
	require.Zero(t, f.count(t, expiryJobs))
	verifyRecovery(t, f, before)
}

// The write really reaches PostgreSQL and the transaction is aborted. River
// also attempts COMMIT on that transaction. Verify both independent reports.
func TestRiverPeriodicWriteRollback(t *testing.T) {
	g := newQueryGate(t, "raw_job_data")
	g.expected = func(_ context.Context, r queryReport) bool {
		return r.level == slog.LevelError && (r.message == periodicInsert || r.message == periodicCommit) && !r.canceled
	}
	f := periodicFixture(t, g)
	addExpiryKey(t, f)
	a := f.h.App()
	before := f.count(t, periodicScans)
	s2Exec(t, f.s2Fixture, `CREATE FUNCTION reject_scan() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'synthetic periodic insert failure' USING ERRCODE='P0001'; END $$`)
	s2Exec(t, f.s2Fixture, `CREATE TRIGGER reject_periodic BEFORE INSERT ON river_job
		FOR EACH ROW WHEN (NEW.kind='personal_key_expiry_scan') EXECUTE FUNCTION reject_scan()`)
	g.armed.Store(true)
	require.NoError(t, a.Engine.Resume(f.ctx))
	receiveBackground(t, g.entry, 15*time.Second)
	close(g.release)
	var e *pgconn.PgError
	require.ErrorAs(t, receiveBackground(t, g.end, 5*time.Second), &e)
	require.Equal(t, "P0001", e.Code)
	for _, msg := range []string{periodicInsert, periodicCommit} {
		rep := receiveBackground(t, g.logs, 5*time.Second)
		require.Equal(t, msg, rep.message)
		require.Equal(t, slog.LevelError, rep.level)
	}
	require.NoError(t, a.Engine.Pause(f.ctx))
	receiveBackground(t, a.River.Stopped(), time.Second)
	require.Len(t, g.logs, 0)
	require.Equal(t, before, f.count(t, periodicScans))
	require.Zero(t, f.count(t, expiryJobs))
	s2Exec(t, f.s2Fixture, "DROP TRIGGER reject_periodic ON river_job")
	t.Log("periodic write P0001 and aborted COMMIT remained ERROR, no partial scan")
	verifyRecovery(t, f, before)
}

func TestRiverPauseWithWorkerInFlight(t *testing.T) {
	g := newQueryGate(t, "begin")
	f := periodicFixture(t, g)
	addExpiryKey(t, f)
	a := f.h.App()
	before := f.count(t, periodicScans)
	db, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	tx, err := db.BeginTx(f.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(f.ctx, "LOCK TABLE personal_key_expiry_scan IN ACCESS EXCLUSIVE MODE")
	require.NoError(t, err)
	require.NoError(t, a.Engine.Resume(f.ctx))
	old := a.River.Stopped()
	f.waitCount(t, 1, `SELECT count(*) FROM pg_stat_activity
		WHERE datname=current_database() AND wait_event_type='Lock'
		AND query LIKE '%FROM personal_key_expiry_scan%' AND cardinality(pg_blocking_pids(pid))>0`)
	f.waitCount(t, 1, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_scan' AND state='running'")
	pause, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, a.Engine.Pause(pause), context.DeadlineExceeded)
	short, finish := context.WithTimeout(f.ctx, 300*time.Millisecond)
	defer finish()
	require.ErrorIs(t, a.Engine.Resume(short), context.DeadlineExceeded)
	select {
	case <-old:
		t.Fatal("River stopped with a worker still blocked")
	default:
	}
	require.Equal(t, before+2, f.count(t, periodicScans))
	require.Zero(t, f.count(t, expiryJobs))
	require.NoError(t, tx.Rollback())
	resume, stop := context.WithTimeout(f.ctx, 20*time.Second)
	defer stop()
	require.NoError(t, a.Engine.Resume(resume))
	receiveBackground(t, old, time.Second)
	require.NotEqual(t, old, a.River.Stopped())
	f.waitCount(t, before+4, periodicScans+" AND state='completed'")
	f.waitCount(t, 1, expirySent)
	require.NoError(t, a.Engine.Pause(f.ctx))
	t.Log("Pause and early Resume exceeded budget, old worker exited before replacement")
	verifyRecovery(t, f, before+4)
}

// No generation must wait for an expiry scan in order to pause. When a
// later generation finally scans, it must re-evaluate the expiry boundary.
func TestRiverRepeatedPauseAtExpiry(t *testing.T) {
	g := newQueryGate(t, "begin")
	f := periodicFixture(t, g)
	a := f.h.App()
	f.addEmail(t, "om", "owner@example.test", false, false)
	days := 1
	key := f.issue(t, "om", &days)
	before := f.count(t, periodicScans)
	for range 3 {
		old := a.River.Stopped()
		g.armed.Store(true)
		require.NoError(t, a.Engine.Resume(f.ctx))
		current := a.River.Stopped()
		require.NotEqual(t, old, current)
		receiveBackground(t, g.entry, 15*time.Second)
		require.NoError(t, a.Engine.Pause(f.ctx))
		receiveBackground(t, current, time.Second)
		err := receiveBackground(t, g.end, time.Second)
		require.ErrorIs(t, err, context.Canceled)
		require.True(t, pgconn.SafeToRetry(err))
		record := receiveBackground(t, g.logs, time.Second)
		require.True(t, record.canceled)
		require.Equal(t, slog.LevelInfo, record.level)
		require.Equal(t, "maintenance.PeriodicJobEnqueuer: Error starting transaction", record.message)
		require.Equal(t, before, f.count(t, periodicScans))
	}
	f.clock(t, key.Key.ExpiresAt)
	require.NoError(t, a.Engine.Resume(f.ctx))
	f.waitCount(t, before+2, periodicScans+" AND state='completed'")
	require.NoError(t, a.Engine.Pause(f.ctx))
	receiveBackground(t, a.River.Stopped(), time.Second)
	require.Equal(t, 1, f.count(t, "SELECT count(*) FROM personal_graphql_api_keys WHERE id=$1 AND expires_at=personal_key_clock()", key.Key.ID))
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders"))
	require.Zero(t, f.count(t, expiryJobs))
	f.h.SMTP().WaitAndAssert()
	sink, err := f.h.D08T1Sink()
	require.NoError(t, err)
	require.Equal(t, harness.D08SinkObservation{}, sink)
	require.Len(t, g.logs, 0)
	t.Log("three canceled generations, resumed at exact expiry, no reminder, job or email")
}
