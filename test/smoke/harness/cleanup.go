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

type pendingCleanup struct {
	name   string
	result <-chan error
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

func (h *Harness) cleanupTimedOut(name string, result <-chan error) {
	h.t.Helper()
	h.pendingCleanup = append(h.pendingCleanup, pendingCleanup{name, result})
	h.t.Errorf("%s: TIMED OUT / STILL ACTIVE / NOT VERIFIED", name)
}

// Observe outstanding work again before returning. A late return is useful
// evidence, but cannot change the original failed timeout into success.
func (h *Harness) reportPendingCleanup() {
	h.t.Helper()
	for _, pending := range h.pendingCleanup {
		select {
		case err := <-pending.result:
			h.t.Logf("%s: returned after its cleanup deadline", pending.name)
			h.reportCleanup(pending.name, err)
		default:
			h.t.Logf("%s: STILL ACTIVE / NOT VERIFIED at cleanup return", pending.name)
		}
	}
	if h.logDrainPending {
		select {
		case <-h.logsDone:
			h.t.Log("drain backend logs: returned after its cleanup deadline")
		default:
			h.t.Log("drain backend logs: STILL ACTIVE / NOT VERIFIED at cleanup return")
		}
	}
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

func (h *Harness) closeResources() {
	h.t.Helper()
	h.closeOnce.Do(func() {
		h.started = false
		budget := h.closeBudget
		if budget == (cleanupBudget{}) {
			budget = defaultCleanupBudget
		}
		defer h.endBackendDiagnostics()
		defer h.reportPendingCleanup()
		// DROP gets a fresh independent budget after every applicable phase.
		drop := h.dropDatabase
		if h.keepDatabase {
			drop = nil
		}
		defer h.cleanupPhase(budget.drop, cleanupStep{"drop database", drop})

		h.stopBackend(budget.application)
		h.phase.Store(releasing)
		if h.cancelWork != nil {
			h.cancelWork()
		}
		if h.cancelTwilioHTTP != nil {
			h.cancelTwilioHTTP()
		}
		h.cleanupPhase(budget.resources,
			cleanupStep{"close Twilio HTTP server", serverCloser(h.twS)},
			cleanupStep{"stop Twilio workers", h.twilioCloser()},
			cleanupStep{"stop Mailpit", h.mailpitCloser()},
			cleanupStep{"close pgmocktime pool", h.pgTimeCloser()},
			cleanupStep{"close application pool", h.poolCloser()},
			cleanupStep{"join engine trigger requests", h.triggerCloser()},
		)
		h.closeBackendLogs(budget.logs)
	})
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
	if h.backendDone == nil {
		h.t.Log("wait for backend to exit: NOT APPLICABLE")
		return stopped
	}
	h.t.Log("wait for backend to exit: ATTEMPTED")
	if err, returned := awaitCleanup(ctx, h.backendDone); returned {
		if h.checkThroughRefresh && stopped && err == nil {
			select {
			case <-h.backend.River.Stopped():
				h.t.Log("final River generation stopped")
			case <-ctx.Done():
				h.t.Error("River workers still running after backend exit")
				stopped = false
			}
		}
		return h.reportCleanup("wait for backend to exit", err) && stopped
	}
	h.cleanupTimedOut("wait for backend to exit", h.backendDone)
	return false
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
	// Give the writer and reader one shared budget. The reader end of the
	// real pipe is closed on a timeout to unblock a stuck producer.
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
		h.t.Log("drain backend logs: COMPLETED")
		h.backendEvents.Range(func(_, _ any) bool {
			h.t.Error("undelivered backend error at log drain")
			return false
		})
	case <-ctx.Done():
		if h.backendLogReader != nil {
			_ = h.backendLogReader.Close()
		}
		h.logDrainPending = true
		h.t.Error("timed out draining backend logs; TIMED OUT / STILL ACTIVE / NOT VERIFIED")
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
