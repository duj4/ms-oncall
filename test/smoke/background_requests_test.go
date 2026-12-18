package smoke

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	sloglogrus "github.com/samber/slog-logrus/v2"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/log"
)

type requestOwner struct {
	*app.App
	pool           *pgxpool.Pool
	run            chan error
	writer         *io.PipeWriter
	drained        chan error
	expectDeadline bool
	failures       atomic.Int32
	expected       func(*logrus.Entry) bool
	closedPipe     atomic.Bool
	owner          atomic.Pointer[app.App]
}

func (o *requestOwner) Levels() []logrus.Level { return logrus.AllLevels }
func (o *requestOwner) Fire(e *logrus.Entry) error {
	if e.Level <= logrus.ErrorLevel && (o.expected == nil || !o.expected(e)) {
		o.failures.Add(1)
	}
	return nil
}

func (o *requestOwner) Write(b []byte) (int, error) {
	if owner := o.owner.Load(); owner != nil {
		select {
		case <-owner.ShutdownDone():
			o.closedPipe.Store(true)
			return 0, io.ErrClosedPipe
		default:
		}
	}
	n, err := o.writer.Write(b)
	if err != nil || n != len(b) {
		o.closedPipe.Store(true)
	}
	return n, err
}

// This second App has a private owner and a real pipe. The ordinary Harness
// continues to own its healthy backend and never handles our expired budget.
func newRequestOwner(t *testing.T, h *harness.Harness, tracer pgx.QueryTracer, configure func(*app.Config, *requestOwner)) *requestOwner {
	t.Helper()
	r, w := io.Pipe()
	o := &requestOwner{run: make(chan error, 1), writer: w, drained: make(chan error, 1)}
	go func() { _, err := io.Copy(io.Discard, r); o.drained <- err }()
	o.pool = h.LifecyclePool(tracer)
	t.Cleanup(func() {
		if o.App != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			err := o.Shutdown(ctx)
			select {
			case <-o.ShutdownDone():
			case <-ctx.Done():
				t.Error("owner did not drain before cleanup deadline")
				<-o.ShutdownDone()
			}
			if o.expectDeadline {
				requireOnlyDeadline(t, err)
			} else if err != nil {
				t.Errorf("unexpected cleanup error %T", err)
			}
			if runErr := <-o.run; runErr != nil {
				t.Errorf("unexpected Run error %T", runErr)
			}
		}
		o.pool.Close()
		if w.Close() != nil || <-o.drained != nil || o.closedPipe.Load() {
			t.Error("failed to deliver all application log writes")
		}
		if n := o.failures.Load(); n != 0 {
			t.Errorf("unexpected application errors: %d", n)
		}
	})
	c := app.Defaults()
	c.APIOnly = true
	c.ListenAddr = "127.0.0.1:0"
	c.SMTPListenAddr = "127.0.0.1:0"
	c.EmailIntegrationDomain = h.App().ConfigStore.Config().EmailIngressDomain()
	c.LogRequests = true
	c.LegacyLogger = log.NewLogger()
	c.LegacyLogger.EnableJSON()
	c.LegacyLogger.SetOutput(o)
	c.LegacyLogger.Logrus().AddHook(o)
	c.Logger = slog.New(sloglogrus.Option{Logger: c.LegacyLogger.Logrus()}.NewLogrusHandler())
	configure(&c, o)
	var err error
	o.App, err = app.NewApp(t.Context(), c, o.pool)
	if err != nil {
		t.Fatal("construct lifecycle backend")
	}
	o.owner.Store(o.App)
	startup, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	go func() { o.run <- o.RunWithStartupContext(context.Background(), startup) }()
	if o.WaitForStartup(startup) != nil {
		t.Fatal("start lifecycle backend")
	}
	return o
}

func requireOnlyDeadline(t *testing.T, err error) {
	t.Helper()
	if err == context.DeadlineExceeded {
		return
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok && len(joined.Unwrap()) > 0 {
		for _, cause := range joined.Unwrap() {
			requireOnlyDeadline(t, cause)
		}
		return
	}
	if inner := errors.Unwrap(err); inner != nil {
		requireOnlyDeadline(t, inner)
		return
	}
	t.Errorf("expected only deadline errors, got %T", err)
}

func noAdmission(t *testing.T, addr string) {
	t.Helper()
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return true
		}
		_ = c.Close()
		return false
	}, 4*time.Second, 10*time.Millisecond)
}

func (o *requestOwner) held(t *testing.T) {
	t.Helper()
	select {
	case <-o.ShutdownDone():
		t.Fatal("completion published while resource still owned")
	default:
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if o.DB().PingContext(ctx) != nil {
		t.Fatal("application database released early")
	}
}

func (o *requestOwner) stop(t *testing.T, addr string, timeout bool) <-chan error {
	t.Helper()
	budget := 12 * time.Second
	if timeout {
		budget = 650 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	o.expectDeadline = timeout
	go func() { done <- o.Shutdown(ctx) }()
	noAdmission(t, addr)
	if timeout {
		require.ErrorIs(t, receiveBackground(t, done, 4*time.Second), context.DeadlineExceeded)
		require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
		done = make(chan error, 1)
		go func() { done <- o.Shutdown(t.Context()) }()
	}
	return done
}

func (o *requestOwner) joined(t *testing.T, done <-chan error) {
	t.Helper()
	err := receiveBackground(t, done, 10*time.Second)
	receiveBackground(t, o.ShutdownDone(), time.Second)
	if o.expectDeadline {
		requireOnlyDeadline(t, err)
	} else {
		require.NoError(t, err)
	}
	require.Error(t, o.DB().PingContext(t.Context()))
	require.False(t, o.closedPipe.Load())
}

type requestBarrier struct {
	armed       atomic.Bool
	in, release chan struct{}
	elapsed     atomic.Bool
}

func newRequestBarrier() *requestBarrier {
	return &requestBarrier{in: make(chan struct{}), release: make(chan struct{})}
}
func (b *requestBarrier) block() {
	if b.armed.CompareAndSwap(true, false) {
		close(b.in)
		select {
		case <-b.release:
		case <-time.After(15 * time.Second):
			b.elapsed.Store(true)
		}
	}
}

type httpProbe struct {
	*requestBarrier
	final   bool
	out     io.Writer
	wrote   chan error
	sqlDone chan struct{}
}
type httpProbeKey struct{}

func (p *httpProbe) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	if !p.final && p.armed.Load() && callerContains("net/http.(*conn).serve") {
		p.block()
		return context.WithValue(ctx, httpProbeKey{}, p)
	}
	return ctx
}
func (p *httpProbe) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(httpProbeKey{}) == p {
		close(p.sqlDone)
	}
}

func callerContains(name string) bool {
	var pc [128]uintptr
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc[:])])
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, name) {
			return true
		}
		if !more {
			return false
		}
	}
}

func (p *httpProbe) Levels() []logrus.Level { return logrus.AllLevels }
func (p *httpProbe) Fire(e *logrus.Entry) error {
	if p.final && strings.Contains(e.Message, "request complete") {
		p.block()
	}
	return nil
}
func (p *httpProbe) Write(data []byte) (int, error) {
	n, err := p.out.Write(data)
	if bytes.Contains(data, []byte("request complete")) {
		p.wrote <- err
	}
	return n, err
}

func TestApplicationHTTPGrace(t *testing.T)      { checkHTTPDrain(t, false, false, false) }
func TestApplicationHTTPDeadline(t *testing.T)   { checkHTTPDrain(t, true, false, false) }
func TestApplicationHTTPDisconnect(t *testing.T) { checkHTTPDrain(t, false, true, false) }
func TestApplicationHTTPFinalLog(t *testing.T)   { checkHTTPDrain(t, true, false, true) }

func checkHTTPDrain(t *testing.T, deadline, disconnect, final bool) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	token := h.GraphQLToken(harness.DefaultGraphQLAdminUserID)
	p := &httpProbe{requestBarrier: newRequestBarrier(), final: final, wrote: make(chan error, 2), sqlDone: make(chan struct{})}
	o := newRequestOwner(t, h, p, func(c *app.Config, o *requestOwner) {
		p.out = o
		c.LegacyLogger.SetOutput(p)
		c.LegacyLogger.Logrus().AddHook(p)
	})
	release := sync.OnceFunc(func() { close(p.release) })
	defer release()
	clientCtx, abort := context.WithCancel(t.Context())
	defer abort()
	req, err := http.NewRequestWithContext(clientCtx, "POST", o.URL()+"/api/graphql", strings.NewReader(`{"query":"{__typename}"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
	p.armed.Store(true)
	client := make(chan int, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			client <- 0
			return
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil || !bytes.Contains(b, []byte(`"__typename":"Query"`)) {
			client <- 1
			return
		}
		client <- res.StatusCode
	}()
	receiveBackground(t, p.in, 6*time.Second)
	if final {
		require.Eventually(t, func() bool { return o.pool.Stat().AcquiredConns() == 0 && o.DB().Stats().InUse == 0 }, 3*time.Second, 10*time.Millisecond)
	} else {
		require.Positive(t, o.DB().Stats().InUse)
	}
	if disconnect {
		abort()
		require.Zero(t, receiveBackground(t, client, 3*time.Second))
	}
	u, err := url.Parse(o.URL())
	require.NoError(t, err)
	wait := o.stop(t, u.Host, deadline)
	if deadline {
		require.Zero(t, receiveBackground(t, client, 3*time.Second))
	}
	o.held(t)
	select {
	case <-p.wrote:
		t.Fatal("log already left the gate")
	case <-wait:
		t.Fatal("second waiter returned early")
	case <-p.sqlDone:
		t.Fatal("query left before release")
	default:
	}
	release()
	if !final {
		receiveBackground(t, p.sqlDone, 4*time.Second)
	}
	writeErr := receiveBackground(t, p.wrote, 5*time.Second)
	require.NoError(t, writeErr)
	if !deadline && !disconnect {
		require.Equal(t, http.StatusOK, receiveBackground(t, client, 4*time.Second))
	}
	o.joined(t, wait)
	require.False(t, p.elapsed.Load())
	t.Logf("deadline=%v disconnected=%v finalLog=%v request write ErrClosedPipe=%v, Done and database release verified", deadline, disconnect, final, errors.Is(writeErr, io.ErrClosedPipe))
}

func TestApplicationBorrowedConnection(t *testing.T) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	o := newRequestOwner(t, h, nil, func(*app.Config, *requestOwner) {})
	conn, err := o.DB().Conn(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	wait := o.stop(t, o.SMTPAddr(), true)
	o.held(t)
	require.NoError(t, conn.PingContext(t.Context()))
	require.NoError(t, conn.Close())
	o.joined(t, wait)
	require.Zero(t, o.DB().Stats().InUse)
	t.Log("final borrowed SQL connection returned after deadline before release")
}
