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
	"github.com/target/goalert/test/smoke/harness"
)

type listenGate struct {
	once    sync.Once
	entered chan struct{}
	end     chan error
	reports chan logrus.Level
}
type listenKey struct{}

func (g *listenGate) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if !strings.HasPrefix(q.SQL, "listen ") {
		return ctx
	}
	g.once.Do(func() {
		close(g.entered)
		select {
		case <-ctx.Done():
		case <-time.After(12 * time.Second):
		}
		ctx = context.WithValue(ctx, listenKey{}, g)
	})
	return ctx
}
func (g *listenGate) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	if ctx.Value(listenKey{}) == g {
		g.end <- q.Err
	}
}
func (g *listenGate) Levels() []logrus.Level { return logrus.AllLevels }
func (g *listenGate) Fire(e *logrus.Entry) error {
	if err, ok := e.Data["error"].(error); ok && strings.HasPrefix(err.Error(), "listen ") && errors.Is(err, context.Canceled) {
		select {
		case g.reports <- e.Level:
		default:
			panic("unexpected extra LISTEN cancellation")
		}
	}
	return nil
}

func TestApplicationPauseDuringListen(t *testing.T) {
	h := harness.NewStoppedHarness(t, "", nil, "")
	defer h.Close()
	g := &listenGate{entered: make(chan struct{}), end: make(chan error, 1), reports: make(chan logrus.Level, 2)}
	h.StartWithQueryTracer(g, func(c *app.Config) {
		c.APIOnly = true
		c.LegacyLogger.Logrus().AddHook(g)
	})
	receiveBackground(t, g.entered, 6*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	require.NoError(t, h.App().Pause(ctx))
	err := receiveBackground(t, g.end, time.Second)
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, pgconn.SafeToRetry(err))
	require.Equal(t, logrus.InfoLevel, receiveBackground(t, g.reports, time.Second))
	require.NoError(t, h.App().Resume(ctx))
	require.Len(t, g.reports, 0)
	// The standard close checks advance a live notification cycle.
	h.RestartGoAlertWithAppCfgHook(func(c *app.Config) { c.APIOnly = false })
}

type messageGate struct {
	once    sync.Once
	locked  chan context.Context
	pid     atomic.Uint32
	release chan struct{}
	result  chan error
}
type messageKey struct{}

func (g *messageGate) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(q.SQL, "lock outgoing_messages in exclusive mode") || strings.EqualFold(q.SQL, "rollback") || strings.EqualFold(q.SQL, "commit") {
		return context.WithValue(ctx, messageKey{}, q.SQL)
	}
	return ctx
}

func (g *messageGate) TraceQueryEnd(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(messageKey{}).(string)
	if sql == "" {
		return
	}
	if strings.HasPrefix(sql, "lock ") && q.Err == nil {
		g.once.Do(func() {
			g.pid.Store(c.PgConn().PID())
			g.locked <- ctx
			select {
			case <-g.release:
			case <-time.After(12 * time.Second):
				g.result <- errors.New("lock gate timed out")
			}
		})
		return
	}
	if !strings.EqualFold(sql, "rollback") && !strings.EqualFold(sql, "commit") {
		return
	}
	if g.pid.CompareAndSwap(c.PgConn().PID(), 0) {
		if strings.EqualFold(sql, "commit") {
			g.result <- errors.New("committed after early pause")
			return
		}
		g.result <- q.Err
	}
}

// Pause after PostgreSQL has locked the outgoing queue. The same connection
// must finish a real rollback before the next generation can take over.
func TestEngineMessagePauseRollback(t *testing.T) {
	h := harness.NewStoppedHarness(t, "", nil, "")
	defer h.Close()
	g := &messageGate{locked: make(chan context.Context, 1), release: make(chan struct{}), result: make(chan error, 2)}
	unblock := sync.OnceFunc(func() { close(g.release) })
	defer unblock()
	h.StartWithQueryTracer(g, func(*app.Config) {})
	a := h.App()
	locked := receiveBackground(t, g.locked, 10*time.Second)
	pid := g.pid.Load()
	require.NotZero(t, pid)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	old := a.River.Stopped()
	pause := make(chan error, 1)
	go func() { pause <- a.Engine.Pause(ctx) }()
	receiveBackground(t, old, 8*time.Second)
	select {
	case <-pause:
		t.Fatal("pause completed with an open message transaction")
	case <-locked.Done():
		t.Fatal("pause canceled the transaction's rollback context")
	default:
	}
	unblock()
	require.NoError(t, receiveBackground(t, g.result, 4*time.Second))
	require.NoError(t, receiveBackground(t, pause, 5*time.Second))
	db, err := h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	var waiting int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid=$1 AND state LIKE 'idle in transaction%'`, pid).Scan(&waiting))
	require.Zero(t, waiting)
	require.NoError(t, a.Engine.Resume(ctx))
	require.NotEqual(t, old, a.River.Stopped())
}
