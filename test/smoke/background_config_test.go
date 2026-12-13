package smoke

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
	"github.com/target/goalert/config"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/sqlutil"
)

type configProbe struct {
	*requestBarrier
	mode       string
	notified   chan struct{}
	notices    atomic.Int32
	listened   chan uint32
	entered    chan context.Context
	ended      chan error
	pid        chan uint32
	original   atomic.Pointer[error]
	level      chan logrus.Level
	active     atomic.Bool
	recoveries atomic.Int32
}

type configReadKey struct{}
type configListenKey struct{}
type configDialKey struct{}

func newConfigProbe(mode string) *configProbe {
	p := &configProbe{requestBarrier: newRequestBarrier(), mode: mode, notified: make(chan struct{}, 2), listened: make(chan uint32, 6), entered: make(chan context.Context, 2), ended: make(chan error, 2), pid: make(chan uint32, 1), level: make(chan logrus.Level, 2)}
	p.armed.Store(mode == "dial")
	return p
}
func (p *configProbe) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	if p.mode == "dial" && p.armed.Load() && callerContains("pgxlisten.") {
		p.entered <- ctx
		p.block()
		return context.WithValue(ctx, configDialKey{}, p)
	}
	return ctx
}
func (p *configProbe) TraceConnectEnd(ctx context.Context, d pgx.TraceConnectEndData) {
	if ctx.Value(configDialKey{}) == p {
		p.ended <- d.Err
	}
}
func (p *configProbe) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "listen ") {
		return context.WithValue(ctx, configListenKey{}, p)
	}
	if (p.mode == "timer" || p.mode == "queued") && p.armed.Load() && callerContains("config.NewStore.func") && callerContains("config.(*Store).ConfigData") {
		p.block()
		return context.WithValue(ctx, configReadKey{}, p)
	}
	if !callerContains("pgxlisten.") || !callerContains("config.(*Store).ConfigData") {
		return ctx
	}
	if callerContains("HandleBacklog") {
		p.recoveries.Add(1)
	} else {
		p.notices.Add(1)
	}
	if !p.armed.Load() {
		return ctx
	}
	p.entered <- ctx
	if p.mode == "cancel" {
		p.armed.Store(false)
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			p.elapsed.Store(true)
		}
	} else {
		if _, err := c.PgConn().Exec(ctx, "SET lock_timeout='1200ms'").ReadAll(); err != nil {
			p.elapsed.Store(true)
		}
		p.pid <- c.PgConn().PID()
		p.block()
	}
	return context.WithValue(ctx, configReadKey{}, p)
}
func (p *configProbe) TraceQueryEnd(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryEndData) {
	if ctx.Value(configListenKey{}) == p && q.Err == nil {
		p.listened <- c.PgConn().PID()
	}
	if ctx.Value(configReadKey{}) == p {
		p.active.Store(ctx.Err() == nil)
		if q.Err != nil {
			p.original.Store(&q.Err)
		}
		p.ended <- q.Err
	}
}

func (p *configProbe) Levels() []logrus.Level { return logrus.AllLevels }
func (p *configProbe) same(e *logrus.Entry) bool {
	err, _ := e.Data["error"].(error)
	observed := p.original.Load()
	return observed != nil && errors.Is(err, *observed)
}
func (p *configProbe) Fire(e *logrus.Entry) error {
	if p.mode == "queued" {
		if e.Message == "Received configuration refresh notification." {
			p.notified <- struct{}{}
		}
		if err, _ := e.Data["error"].(error); err == context.Canceled && e.Message == "Configuration refresh stopped before sending." {
			p.level <- e.Level
		}
	}
	if p.same(e) {
		p.level <- e.Level
	}
	return nil
}
func (p *configProbe) configure(c *app.Config, o *requestOwner) {
	c.LegacyLogger.Logrus().AddHook(p)
	if p.mode == "queued" {
		c.LegacyLogger.EnableDebug()
	}
	if p.mode == "cancel" || p.mode == "queued" {
		c.APIOnly = false
	}
	if p.mode == "fault" {
		o.expected = func(e *logrus.Entry) bool { return p.same(e) }
	}
}

// The normal config INSERT trigger emits the only notification. A second
// backend owns the write, so it cannot refresh the tested cache directly.
func persistConfig(t *testing.T, h *harness.Harness, o *requestOwner) bool {
	t.Helper()
	ctx := permission.SystemContext(t.Context(), "ConfigLifecycle")
	before := o.ConfigStore.Config().General.DisableMessageBundles
	require.Equal(t, before, h.App().ConfigStore.Config().General.DisableMessageBundles)
	_, _, old, err := h.App().ConfigStore.ConfigData(ctx, nil)
	require.NoError(t, err)
	require.NoError(t, h.App().ConfigStore.UpdateConfig(ctx, func(c config.Config) (config.Config, error) {
		c.General.DisableMessageBundles = !before
		return c, nil
	}))
	_, _, updated, err := h.App().ConfigStore.ConfigData(ctx, nil)
	require.NoError(t, err)
	require.False(t, string(old) == string(updated))
	require.Equal(t, !before, h.App().ConfigStore.Config().General.DisableMessageBundles)
	return !before
}

func TestApplicationConfigPause(t *testing.T)    { checkConfigStop(t, false) }
func TestApplicationConfigShutdown(t *testing.T) { checkConfigStop(t, true) }
func checkConfigStop(t *testing.T, shutdown bool) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	p := newConfigProbe("cancel")
	o := newRequestOwner(t, h, p, p.configure)
	old := receiveBackground(t, p.listened, 5*time.Second)
	p.armed.Store(true)
	want := persistConfig(t, h, o)
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	query := receiveBackground(t, p.entered, 5*time.Second)
	require.NoError(t, query.Err())
	if shutdown {
		require.NoError(t, o.Shutdown(ctx))
		receiveBackground(t, o.ShutdownDone(), time.Second)
	} else {
		require.NoError(t, o.Pause(ctx))
	}
	err := receiveBackground(t, p.ended, 2*time.Second)
	require.True(t, sqlutil.CanceledBeforeSend(err))
	require.False(t, sqlutil.CanceledBeforeSend(errors.Join(err)))
	require.False(t, sqlutil.CanceledBeforeSend(errors.Join(err, &pgconn.PgError{Code: "55P03"})))
	require.Equal(t, context.Canceled, context.Cause(query))
	require.Equal(t, logrus.InfoLevel, receiveBackground(t, p.level, time.Second))
	require.False(t, p.elapsed.Load())
	require.NotEqual(t, want, o.ConfigStore.Config().General.DisableMessageBundles)
	if !shutdown {
		require.NoError(t, o.Resume(ctx))
		require.NotEqual(t, old, receiveBackground(t, p.listened, 3*time.Second))
		require.Equal(t, int32(1), p.recoveries.Load())
		require.Equal(t, want, o.ConfigStore.Config().General.DisableMessageBundles)
	}
	require.Empty(t, p.level)
	t.Logf("persisted config NOTIFY, shutdown=%t, confirmed pre-send INFO, recovery SELECTs=%d", shutdown, p.recoveries.Load())
}

func TestApplicationListenerDialPause(t *testing.T) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	p := newConfigProbe("dial")
	unblock := sync.OnceFunc(func() { close(p.release) })
	defer unblock()
	o := newRequestOwner(t, h, p, p.configure)
	dial := receiveBackground(t, p.entered, 5*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	paused := make(chan error, 1)
	go func() { paused <- o.Pause(ctx) }()
	select {
	case <-dial.Done():
		t.Fatal("pause canceled an admitted dial")
	case <-paused:
		t.Fatal("pause abandoned an admitted dial")
	case <-time.After(150 * time.Millisecond):
	}
	unblock()
	require.NoError(t, receiveBackground(t, p.ended, 4*time.Second))
	require.NoError(t, receiveBackground(t, paused, 4*time.Second))
	require.False(t, p.elapsed.Load())
	require.Empty(t, p.listened)
	require.NoError(t, o.Resume(ctx))
	require.NotZero(t, receiveBackground(t, p.listened, 3*time.Second))
	require.Equal(t, int32(1), p.recoveries.Load())
	t.Log("Pause joined the admitted connection attempt, next generation registered and reconciled")
}

func TestApplicationConfigLock(t *testing.T)      { checkConfigLock(t, false, false) }
func TestApplicationConfigRetry(t *testing.T)     { checkConfigLock(t, true, false) }
func TestApplicationConfigRetryStop(t *testing.T) { checkConfigLock(t, true, true) }

func checkConfigLock(t *testing.T, backlog, shutdown bool) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	p := newConfigProbe("fault")
	o := newRequestOwner(t, h, p, p.configure)
	unblock := sync.OnceFunc(func() { close(p.release) })
	defer unblock()
	receiveBackground(t, p.listened, 4*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	db, err := h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	resumed := make(chan error, 1)
	var want bool
	if backlog {
		require.NoError(t, o.Pause(ctx))
		want = persistConfig(t, h, o)
		p.armed.Store(true)
		go func() { resumed <- o.Resume(ctx) }()
	} else {
		p.armed.Store(true)
		_, err = db.ExecContext(ctx, "select pg_notify('/goalert/config-refresh','')")
		require.NoError(t, err)
	}
	receiveBackground(t, p.entered, 5*time.Second)
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "lock table config in access exclusive mode")
	require.NoError(t, err)
	unblock()
	waitDatabaseLock(t, h, receiveBackground(t, p.pid, 2*time.Second))
	var fault *pgconn.PgError
	require.ErrorAs(t, receiveBackground(t, p.ended, 5*time.Second), &fault)
	require.Equal(t, "55P03", fault.Code)
	require.Equal(t, logrus.ErrorLevel, receiveBackground(t, p.level, 2*time.Second))
	require.False(t, p.elapsed.Load())
	require.True(t, p.active.Load(), "context active at SQL failure")
	require.NoError(t, tx.Rollback())
	if backlog {
		select {
		case <-resumed:
			t.Fatal("ready after failed backlog")
		default:
		}
		require.NotEqual(t, want, o.ConfigStore.Config().General.DisableMessageBundles)
		if shutdown {
			require.NoError(t, o.Shutdown(ctx))
			require.Error(t, receiveBackground(t, resumed, 2*time.Second))
			receiveBackground(t, o.ShutdownDone(), time.Second)
		} else {
			require.NoError(t, receiveBackground(t, resumed, 5*time.Second))
			require.Equal(t, int32(2), p.recoveries.Load())
			require.Equal(t, want, o.ConfigStore.Config().General.DisableMessageBundles)
		}
	}
	require.Empty(t, p.level)
	t.Logf("real 55P03 at ERROR, backlog=%v shutdown=%v recovery attempts=%d", backlog, shutdown, p.recoveries.Load())
}

// The timer is intentionally real. Both the query and its final callback
// must finish even though a Shutdown waiter has exceeded its budget.
func TestApplicationConfigTimer(t *testing.T) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	p := newConfigProbe("timer")
	o := newRequestOwner(t, h, p, p.configure)
	unblock := sync.OnceFunc(func() { close(p.release) })
	defer unblock()
	p.armed.Store(true)
	receiveBackground(t, p.in, 70*time.Second)
	wait := o.stop(t, o.SMTPAddr(), true)
	o.held(t)
	unblock()
	require.NoError(t, receiveBackground(t, p.ended, 5*time.Second))
	o.joined(t, wait)
	require.False(t, p.elapsed.Load())
	require.NoError(t, o.ConfigStore.Shutdown(t.Context()))
	t.Log("real timer reload completed after deadline, joined before database close")
}

// Force the real notification to queue behind the periodic reader.
// Pause must join the canceled notification while the timer still owns SQL.
func TestApplicationConfigQueued(t *testing.T) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	p := newConfigProbe("queued")
	o := newRequestOwner(t, h, p, p.configure)
	unblock := sync.OnceFunc(func() { close(p.release) })
	defer unblock()
	old := receiveBackground(t, p.listened, 6*time.Second)
	p.armed.Store(true)
	receiveBackground(t, p.in, 70*time.Second)
	want := persistConfig(t, h, o)
	receiveBackground(t, p.notified, 3*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	require.NoError(t, o.Pause(ctx))
	require.Equal(t, logrus.InfoLevel, receiveBackground(t, p.level, time.Second))
	require.Empty(t, p.ended)
	require.Zero(t, p.notices.Load())
	require.NotEqual(t, want, o.ConfigStore.Config().General.DisableMessageBundles)
	unblock()
	require.NoError(t, receiveBackground(t, p.ended, 3*time.Second))
	require.NoError(t, o.Resume(ctx))
	require.NotEqual(t, old, receiveBackground(t, p.listened, 3*time.Second))
	require.Equal(t, int32(1), p.recoveries.Load())
	require.Equal(t, want, o.ConfigStore.Config().General.DisableMessageBundles)
	require.Empty(t, p.level)
	require.False(t, p.elapsed.Load())
	t.Log("queued NOTIFY stopped at INFO before pgx, active timer joined, resumed with persisted value")
}
