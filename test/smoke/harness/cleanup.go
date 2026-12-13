package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"time"

	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/util/sqlutil"
)

type cleanupBudget struct {
	application, resources, logs, drop time.Duration
}

var defaultCleanupBudget = cleanupBudget{
	application: 30 * time.Second,
	resources:   12 * time.Second,
	logs:        5 * time.Second,
	drop:        30 * time.Second,
}

type cleanupStep struct {
	name string
	run  func(context.Context) error
}

var (
	errCleanupPanic  = errors.New("cleanup panic")
	errCleanupGoexit = errors.New("cleanup exited without returning")
)

// Only the calling goroutine reports to testing. A callback that fails to
// return retains its resource ownership and can publish exactly one result
// into its buffered channel even after its phase has expired.
func startCleanup(ctx context.Context, step cleanupStep) <-chan error {
	result := make(chan error, 1)
	go func() {
		err := errCleanupGoexit
		defer func() {
			if recover() != nil {
				err = errCleanupPanic
			}
			result <- err
		}()
		err = step.run(ctx)
	}()
	return result
}

func (h *Harness) cleanupPhase(budget time.Duration, steps ...cleanupStep) bool {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	results := make([]<-chan error, len(steps))
	for i, step := range steps {
		if step.run == nil {
			h.t.Logf("%s: NOT APPLICABLE", step.name)
			continue
		}
		h.t.Logf("%s: ATTEMPTED", step.name)
		results[i] = startCleanup(ctx, step)
	}
	ok := true
	for i, result := range results {
		if result == nil {
			continue
		}
		name := steps[i].name
		if err, returned := awaitCleanup(ctx, result); returned {
			ok = h.reportCleanup(name, err) && ok
		} else {
			h.cleanupTimedOut(name, result)
			ok = false
		}
	}
	return ok
}

// A budget limits success, not ownership. A stuck producer is ultimately
// bounded by the package timeout and the Runner's supervised process group.
// Never let a late callback race the next phase or a database drop.
func (h *Harness) cleanupTimedOut(name string, result <-chan error) {
	h.t.Helper()
	h.t.Errorf("%s: TIMED OUT / STILL ACTIVE / NOT VERIFIED", name)
	err := <-result
	h.t.Logf("%s: returned after its cleanup deadline", name)
	h.reportCleanup(name, err)
}

func awaitCleanup(ctx context.Context, result <-chan error) (error, bool) {
	select {
	case err := <-result:
		return err, true
	case <-ctx.Done():
		select {
		case err := <-result:
			return err, true
		default:
			return nil, false
		}
	}
}

// Only errors already classified by the operation may carry diagnostic text.
type cleanupDiagnostic string

func (d cleanupDiagnostic) Error() string { return string(d) }

func (h *Harness) reportCleanup(name string, err error) bool {
	h.t.Helper()
	switch diagnostic := err.(type) {
	case nil:
		h.t.Logf("%s: COMPLETED", name)
		return true
	case cleanupDiagnostic:
		h.t.Errorf("%s: FAILED (%s); resource state NOT VERIFIED", name, diagnostic)
	default:
		switch {
		case err == errCleanupPanic:
			h.t.Errorf("%s: FAILED (cleanup panic); resource state NOT VERIFIED", name)
		case err == errCleanupGoexit:
			h.t.Errorf("%s: FAILED (cleanup exited without returning); resource state NOT VERIFIED", name)
		case errors.Is(err, context.DeadlineExceeded):
			h.t.Errorf("%s: TIMED OUT (operation returned); resource state NOT VERIFIED", name)
		default:
			h.t.Errorf("%s: FAILED (details withheld); resource state NOT VERIFIED", name)
		}
	}
	return false
}

func (h *Harness) budget() cleanupBudget {
	if h.closeBudget == (cleanupBudget{}) {
		return defaultCleanupBudget
	}
	return h.closeBudget
}

// StopProducers runs the live notification checks once, then joins every
// producer. Mailpit, the recorded mock results and the fixture database
// remain available for read-only assertions until Close.
func (h *Harness) StopProducers() {
	h.t.Helper()
	defer h.stopProducers()
	h.checkNotifications()
}

func (h *Harness) stopProducers() {
	h.stopOnce.Do(func() {
		budget := h.budget()
		h.cleanupPhase(budget.resources, cleanupStep{"join engine trigger requests", h.triggerCloser()})
		h.stopBackend(budget.application)
		h.started = false
		h.phase.Store(releasing)
		if h.cancelTwilioHTTP != nil {
			h.cancelTwilioHTTP()
		}
		h.cleanupPhase(budget.resources,
			cleanupStep{"close Twilio HTTP server", serverCloser(h.twS)},
			cleanupStep{"stop Twilio workers", h.twilioCloser()},
		)
		h.closeBackendLogs(budget.logs)
		h.endBackendDiagnostics()
	})
}

func (h *Harness) closeResources() {
	h.t.Helper()
	h.closeOnce.Do(func() {
		h.stopProducers()
		budget := h.budget()
		if h.cancelWork != nil {
			h.cancelWork()
		}
		h.cleanupPhase(budget.resources,
			cleanupStep{"stop Mailpit", h.mailpitCloser()},
			cleanupStep{"close pgmocktime pool", h.pgTimeCloser()},
			cleanupStep{"close application pool", h.poolCloser()},
		)
		drop := h.dropDatabase
		if h.keepDatabase {
			drop = nil
		}
		h.cleanupPhase(budget.drop, cleanupStep{"drop database", drop})
	})
}

// HTTPShutdown records the loopback probe for one stopped generation.
type HTTPShutdown struct {
	URL    string
	Closed bool
}

// TrackHTTPShutdown enables a probe after each Run exits, before a restart
// can reuse the port. Call once on first startup and read after Close.
func (h *Harness) TrackHTTPShutdown() func() []HTTPShutdown {
	h.httpShutdown = []HTTPShutdown{}
	return func() []HTTPShutdown {
		if uint64(len(h.httpShutdown)) != h.generation.Load() {
			h.t.Error("missing HTTP shutdown observation")
		}
		return h.httpShutdown
	}
}

func httpListenerClosed(endpoint string) bool {
	address, ok := strings.CutPrefix(endpoint, "http://")
	host, _, err := net.SplitHostPort(address)
	if !ok || err != nil || !net.ParseIP(host).IsLoopback() {
		return false
	}
	c, err := net.DialTimeout("tcp", address, 500*time.Millisecond)
	if c != nil {
		_ = c.Close()
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func (h *Harness) stopBackend(budget time.Duration) bool {
	h.phase.Store(stopping)
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	stop := h.shutdownBackend
	if stop == nil {
		h.t.Log("shutdown backend cleanly: NOT APPLICABLE")
	}
	stopped := true
	if stop != nil {
		h.t.Log("shutdown backend cleanly: ATTEMPTED")
		wait := startCleanup(ctx, cleanupStep{run: stop})
		if err, returned := awaitCleanup(ctx, wait); returned {
			if errors.Is(err, context.DeadlineExceeded) {
				h.t.Error("shutdown backend cleanly: database operation timed out; TIMED OUT (operation returned); resource state NOT VERIFIED")
				stopped = false
			} else {
				stopped = h.reportCleanup("shutdown backend cleanly", err)
			}
		} else {
			h.cleanupTimedOut("shutdown backend cleanly", wait)
			stopped = false
		}
	}
	if h.cancelBackend != nil {
		h.cancelBackend()
	}
	// A caller can time out or Run can return on cancellation before
	// application shutdown is complete. Neither transfers ownership.
	if h.backend != nil {
		select {
		case <-h.backend.ShutdownDone():
		case <-ctx.Done():
			stopped = false
			h.t.Error("application shutdown still active at deadline")
			<-h.backend.ShutdownDone()
		}
		if !stopped {
			h.reportCleanup("final backend shutdown result", h.backend.Shutdown(context.Background()))
		}
	}
	if h.backendDone == nil {
		h.t.Log("wait for backend to exit: NOT APPLICABLE")
		return stopped
	}
	h.t.Log("wait for backend to exit: ATTEMPTED")
	if err, returned := awaitCleanup(ctx, h.backendDone); returned {
		stopped = h.reportCleanup("wait for backend to exit", err) && stopped
	} else {
		h.cleanupTimedOut("wait for backend to exit", h.backendDone)
		stopped = false
	}
	// An error may have been sent just before the Run wrapper exited.
	<-h.backendDone
	if h.httpShutdown != nil && h.backend != nil {
		endpoint := h.backend.URL()
		closed := httpListenerClosed(endpoint)
		h.httpShutdown = append(h.httpShutdown, HTTPShutdown{URL: endpoint, Closed: closed})
		if !closed {
			h.t.Error("task HTTP listener closure not verified before PG cleanup")
			stopped = false
		}
	}
	if h.checkThroughRefresh && h.started && h.backend != nil {
		select {
		case <-h.backend.River.Stopped():
		case <-ctx.Done():
			h.t.Error("River workers still running after backend exit")
			stopped = false
			<-h.backend.River.Stopped()
		}
		h.t.Log("final River generation stopped")
	}
	return stopped
}

func (h *Harness) closeBackendLogs(budget time.Duration) {
	h.t.Helper()
	h.mx.Lock()
	h.closing = true
	h.mx.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	var closeWriter func(context.Context) error
	if writer := h.backendLogs; writer != nil {
		closeWriter = func(context.Context) error {
			if writer.Close() != nil {
				return cleanupDiagnostic("I/O error (details withheld)")
			}
			return nil
		}
	}
	// Give the writer and reader one shared budget. Keep the reader
	// alive until the last write and the final evidence check have returned.
	if closeWriter == nil {
		h.t.Log("close backend log writer: NOT APPLICABLE")
	} else {
		h.t.Log("close backend log writer: ATTEMPTED")
		writerResult := startCleanup(ctx, cleanupStep{run: closeWriter})
		if err, returned := awaitCleanup(ctx, writerResult); returned {
			if err == cleanupDiagnostic("I/O error (details withheld)") {
				h.t.Error("close backend log writer: I/O error (details withheld); FAILED")
			} else {
				h.reportCleanup("close backend log writer", err)
			}
		} else {
			h.cleanupTimedOut("close backend log writer", writerResult)
		}
	}
	if h.logsDone == nil {
		h.t.Log("drain backend logs: NOT APPLICABLE")
		return
	}
	h.t.Log("drain backend logs: ATTEMPTED")
	select {
	case <-h.logsDone:
	case <-ctx.Done():
		h.t.Error("timed out draining backend logs; TIMED OUT / STILL ACTIVE / NOT VERIFIED")
		<-h.logsDone
	}
	h.t.Log("drain backend logs: COMPLETED")
	h.backendEvents.Range(func(_, _ any) bool {
		h.t.Error("undelivered backend error at log drain")
		return false
	})
	h.mx.Lock()
	defer h.mx.Unlock()
	if len(h.expectedBackendErrors) != 0 {
		h.t.Error("expected backend error missing at log drain")
	}
}

func (h *Harness) dropSmokeDatabase(ctx context.Context) error {
	if privateDB != nil && (h.allocatedDatabase == "" || h.allocatedDatabase != h.dbName) {
		return cleanupDiagnostic("drop database: " + pgtest.ErrTarget.Error())
	}
	conn, err := connectMaintenanceDB(ctx)
	if err != nil {
		return cleanupDiagnostic("connect to drop database: " + safeDBError(err))
	}
	_, dropErr := conn.Exec(ctx, "drop database "+sqlutil.QuoteID(h.dbName))
	closeErr := conn.Close(ctx)
	switch {
	case dropErr != nil && closeErr != nil:
		return cleanupDiagnostic(fmt.Sprintf("DROP: %s; close drop database connection: %s", safeDBError(dropErr), safeDBError(closeErr)))
	case dropErr != nil:
		return cleanupDiagnostic(safeDBError(dropErr))
	case closeErr != nil:
		return cleanupDiagnostic("close drop database connection: " + safeDBError(closeErr))
	default:
		return nil
	}
}

func newMockHTTPServer(handler http.Handler) (*httptest.Server, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	server := httptest.NewUnstartedServer(handler)
	server.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Start()
	return server, cancel
}

func serverCloser(server *httptest.Server) func(context.Context) error {
	if server == nil {
		return nil
	}
	return func(context.Context) error {
		server.CloseClientConnections()
		server.Close()
		return nil
	}
}

func (h *Harness) twilioCloser() func(context.Context) error {
	if h.closeTwilioWorkers == nil {
		return nil
	}
	return func(context.Context) error { h.closeTwilioWorkers(); return nil }
}

func (h *Harness) mailpitCloser() func(context.Context) error {
	if h.email == nil || h.email.mp.cleanup == nil {
		return nil
	}
	return func(context.Context) error { return h.email.mp.cleanup() }
}

func (h *Harness) pgTimeCloser() func(context.Context) error {
	if h.pgTime == nil {
		return nil
	}
	return func(context.Context) error { h.pgTime.Close(); return nil }
}

func (h *Harness) poolCloser() func(context.Context) error {
	if h.appPool == nil {
		return nil
	}
	return func(context.Context) error { h.appPool.Close(); return nil }
}

func (h *Harness) triggerCloser() func(context.Context) error {
	if h.tw == nil {
		return nil
	}
	return h.tw.joinTriggers
}
