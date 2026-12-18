package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/target/goalert/app"
	"github.com/target/goalert/devtools/mocktwilio"
)

func TestHarnessBoundedCleanup(t *testing.T) {
	const key = "GOALERT_FIX1_CLEANUP_CHILD"
	mode := os.Getenv(key)
	if mode != "" {
		probeCleanup(t, mode)
		return
	}
	for _, tc := range []struct {
		mode string
		exit int
		want []string
	}{
		{"active-handler", 1, []string{"shutdown backend cleanly: database operation timed out", "drop database: COMPLETED", "mock cancellation observed before release", "close Twilio HTTP server: TIMED OUT / STILL ACTIVE / NOT VERIFIED"}},
		{"multiple-stalls", 1, []string{"shutdown backend cleanly: TIMED OUT / STILL ACTIVE / NOT VERIFIED", "stop Twilio workers: TIMED OUT / STILL ACTIVE / NOT VERIFIED", "close application pool: TIMED OUT / STILL ACTIVE / NOT VERIFIED", "close backend log writer: TIMED OUT / STILL ACTIVE / NOT VERIFIED", "timed out draining backend logs", "drop database: FAILED", "fresh drop context verified", "blocked fixtures released and joined"}},
		{"panic-with-cleanup-panic", 2, []string{"panic: fix1 primary panic", "shutdown backend cleanly: FAILED (cleanup panic)", "drop database: COMPLETED"}},
		{"panic-with-write-failure", 2, []string{"panic: fix1 primary panic", "close backend log writer: I/O error", "drop database: COMPLETED"}},
		{"cleanup-goexit", 1, []string{"shutdown backend cleanly: FAILED (cleanup exited without returning)", "close backend log writer: I/O error", "drop database: FAILED"}},
		{"debug-db", 0, []string{"drop database: NOT APPLICABLE", "close backend log writer: COMPLETED"}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			runSafeChild(t, key, tc.mode, "^TestHarnessBoundedCleanup$", tc.exit, []string{fixtureSecret}, tc.want)
		})
	}
}

func probeCleanup(t *testing.T, mode string) {
	t.Helper()
	h := &Harness{
		t: t,
		closeBudget: cleanupBudget{
			application: 180 * time.Millisecond, resources: 180 * time.Millisecond,
			logs: 180 * time.Millisecond, drop: time.Second,
		},
		dropDatabase: func(ctx context.Context) error { return ctx.Err() },
	}
	if mode == "active-handler" {
		probeActiveMockCleanup(t, h)
		return
	}
	if mode == "multiple-stalls" {
		probeMultipleStalls(t, h)
		return
	}
	defer h.Close()
	switch mode {
	case "panic-with-cleanup-panic":
		h.shutdownBackend = func(context.Context) error { panic(fixtureSecret + "secondary_panic") }
		panic("fix1 primary panic")
	case "panic-with-write-failure":
		h.backendLogs = diagnosticCloser(func() error { return errors.New(fixtureSecret + "writer_error") })
		panic("fix1 primary panic")
	case "cleanup-goexit":
		h.shutdownBackend = func(context.Context) error { runtime.Goexit(); return nil }
		h.backendLogs = diagnosticCloser(func() error { return errors.New(fixtureSecret + "writer_error") })
		h.dropDatabase = func(context.Context) error { return errors.New(fixtureSecret + "drop_error") }
	case "debug-db":
		h.keepDatabase = true
		h.dropDatabase = func(context.Context) error { return errors.New("unexpected debug drop") }
		h.backendLogs = diagnosticCloser(func() error { return nil })
	default:
		t.Fatal("unknown cleanup probe")
	}
}

func probeActiveMockCleanup(t *testing.T, h *Harness) {
	t.Helper()
	active, canceled, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseHandler := func() { once.Do(func() { close(release) }) }
	defer releaseHandler()
	h.twS, h.cancelTwilioHTTP = newMockHTTPServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		defer close(exited)
		close(active)
		<-r.Context().Done()
		close(canceled)
		<-release
	}))
	t.Cleanup(h.twS.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.twS.URL, nil)
		if err == nil {
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}
	}()
	awaitTestSignal(t, active, "mock HTTP handler did not start")
	h.shutdownBackend = func(context.Context) error {
		return fmt.Errorf("%s: %w", fixtureSecret+"shutdown_error", context.DeadlineExceeded)
	}
	drop := make(chan bool, 1)
	h.dropDatabase = func(ctx context.Context) error {
		drop <- ctx.Err() == nil
		return ctx.Err()
	}
	returned := make(chan struct{})
	go func() { h.Close(); close(returned) }()
	awaitTestSignal(t, canceled, "mock HTTP handler did not observe cancellation")
	select {
	case <-exited:
		t.Fatal("handler exited before fixture release")
	case <-drop:
		t.Fatal("drop raced handler")
	case <-returned:
		t.Fatal("cleanup returned with a live handler")
	case <-time.After(2 * h.closeBudget.resources):
	}
	t.Log("mock cancellation observed before release")
	releaseHandler()
	awaitTestSignal(t, returned, "cleanup did not finish")
	if !<-drop {
		t.Fatal("drop context already expired")
	}
	awaitTestSignal(t, exited, "mock HTTP handler did not exit after release")
	awaitTestSignal(t, clientDone, "mock HTTP client did not exit")
}

func probeMultipleStalls(t *testing.T, h *Harness) {
	t.Helper()
	started := make(chan string, 3)
	release := make(chan struct{})
	block := func(name string) { started <- name; <-release }
	h.shutdownBackend = func(context.Context) error { block("application"); return nil }
	h.closeTwilioWorkers = func() { block("worker") }
	h.logsDone = make(chan struct{})
	h.backendLogs = diagnosticCloser(func() error { block("writer"); return nil })
	pool, giveBack := borrowedPoolFixture(t)
	h.appPool = pool
	drop := make(chan bool, 1)
	h.dropDatabase = func(ctx context.Context) error {
		drop <- ctx.Err() == nil && pool.Stat().AcquiredConns() == 0
		return errors.New(fixtureSecret + "drop_error")
	}
	returned := make(chan struct{})
	go func() { h.Close(); close(returned) }()
	stillOwned := func() {
		t.Helper()
		select {
		case <-drop:
			t.Fatal("DROP before completion")
		case <-returned:
			t.Fatal("cleanup returned early")
		case <-started:
			t.Fatal("next phase started before completion")
		case <-time.After(2 * h.closeBudget.resources):
		}
	}
	for _, want := range []string{"application", "worker", "writer"} {
		if got := <-started; got != want {
			t.Fatal("cleanup phases out of order")
		}
		stillOwned()
		release <- struct{}{}
	}
	stillOwned()
	close(h.logsDone)
	stillOwned()
	giveBack()
	awaitTestSignal(t, returned, "cleanup did not finish")
	if !<-drop {
		t.Fatal("drop context expired or pool still borrowed")
	}
	t.Log("fresh drop context verified")
	t.Log("blocked fixtures released and joined")
}

// The connection is borrowed from a real pgxpool. A local in-memory startup
// handshake gives the pool a connection without accessing a database.
func borrowedPoolFixture(t *testing.T) (*app.ApplicationPool, func()) {
	t.Helper()
	cfg, err := pgxpool.ParseConfig("postgres://synthetic@127.0.0.1/fixture?sslmode=disable")
	if err != nil {
		t.Fatal("parse in-memory pool fixture")
	}
	wireDone := make(chan struct{})
	cfg.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer close(wireDone)
			defer server.Close()
			wire := pgproto3.NewBackend(server, server)
			if _, err := wire.ReceiveStartupMessage(); err != nil {
				return
			}
			wire.Send(&pgproto3.AuthenticationOk{})
			wire.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			if wire.Flush() != nil {
				return
			}
			for {
				msg, err := wire.Receive()
				parse, ok := msg.(*pgproto3.Parse)
				if err != nil || !ok || !receiveParams(wire) || !admitWire(wire, parse.Query) {
					return
				}
			}
		}()
		return client, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	pool, err := app.NewApplicationPool(ctx, cfg)
	if err != nil {
		t.Fatal("create in-memory pool fixture")
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal("borrow in-memory pool connection")
	}
	return pool, func() {
		conn.Release()
		awaitTestSignal(t, wireDone, "pool transport remained open after connection return")
	}
}

func awaitTestSignal(t *testing.T, ch <-chan struct{}, message string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(message)
	}
}

func TestTwilioMockCancelsCallback(t *testing.T) {
	entered, canceled := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, fixtureSecret+"callback_body")
		w.(http.Flusher).Flush()
		close(entered)
		<-r.Context().Done()
		close(canceled)
	}))
	defer srv.Close()
	mock := mocktwilio.NewServer(mocktwilio.Config{MinQueueTime: time.Millisecond})
	if err := mock.RegisterSMSCallback("+12025550119", srv.URL); err != nil {
		t.Fatal("register synthetic callback")
	}
	sent, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sent)
		_ = mock.SendSMS("+12025550126", "+12025550119", fixtureSecret+"callback_sms")
	}()
	awaitTestSignal(t, entered, "mock worker did not open HTTP callback")
	go func() {
		defer close(joined)
		mock.Close()
	}()
	awaitTestSignal(t, canceled, "mock callback request didn't observe cancellation")
	awaitTestSignal(t, joined, "mock worker did not join")
	awaitTestSignal(t, sent, "mock SMS caller did not return")
}
