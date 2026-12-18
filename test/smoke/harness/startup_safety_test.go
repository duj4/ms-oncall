package harness

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/target/goalert/app"
	"github.com/target/goalert/util/log"
)

func TestHarnessStartupSafety(t *testing.T) {
	const key = "GOALERT_FIX2_STARTUP_CHILD"
	if mode := os.Getenv(key); mode != "" {
		// These subprocesses exercise the legacy path with synthetic TCP fixtures.
		privateDB = nil
		syntheticFixture = true
		switch mode {
		case "migration-lock":
			probeAllocationMigration(t)
		case "construct", "startup", "restart":
			probeApplicationFailure(t, mode)
		case "twilio-join":
			probeTwilioJoin(t)
		default:
			t.Fatal("unknown startup probe")
		}
		return
	}

	for _, tc := range []struct {
		mode string
		want []string
	}{
		{"migration-lock", []string{"migration lock retried", "run migration: database operation timed out", "drop database: COMPLETED"}},
		{"construct", []string{"database admission query observed", "construct backend: database operation timed out", "drop database: COMPLETED"}},
		{"startup", []string{"startup query observed", "start backend: PostgreSQL error (SQLSTATE XX000)", "application listener closed", "drop database: COMPLETED"}},
		{"restart", []string{"Stopping backend for restart", "construct backend: database operation timed out", "application listener closed", "drop database: COMPLETED"}},
		{"twilio-join", []string{"join Twilio trigger: TIMED OUT / STILL ACTIVE / NOT VERIFIED", "join engine trigger requests: TIMED OUT / STILL ACTIVE / NOT VERIFIED", "drop database: COMPLETED", "late trigger exited"}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			runSafeChild(t, key, tc.mode, "^TestHarnessStartupSafety$", 1,
				[]string{fixtureSecret, "postgres://"}, tc.want)
		})
	}
}

type startupWire struct {
	addr    string
	mu      sync.Mutex
	queries []string
	dials   int
}

func newStartupWire(t *testing.T, respond func(*pgproto3.Backend, string) bool) *startupWire {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("open test protocol listener")
	}
	return newStartupWireListener(t, ln, respond)
}

func newStartupWireListener(t *testing.T, ln net.Listener, respond func(*pgproto3.Backend, string) bool) *startupWire {
	t.Helper()
	f := &startupWire{addr: ln.Addr().String()}
	var connections sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.dials++
			f.mu.Unlock()
			connections.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				wire := pgproto3.NewBackend(conn, conn)
				message, err := wire.ReceiveStartupMessage()
				if err != nil {
					return
				}
				if _, ok := message.(*pgproto3.StartupMessage); !ok {
					return
				}
				wire.Send(&pgproto3.AuthenticationOk{})
				wire.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
				wire.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
				wire.Send(&pgproto3.BackendKeyData{ProcessID: 1234, SecretKey: []byte{0, 0, 1, 2}})
				if !protocolReady(wire) {
					return
				}
				for {
					message, err := wire.Receive()
					if err != nil {
						return
					}
					var sql string
					switch message := message.(type) {
					case *pgproto3.Query:
						sql = message.String
					case *pgproto3.Parse:
						sql = message.Query
						if !receiveParams(wire) {
							return
						}
					default:
						return
					}
					f.mu.Lock()
					f.queries = append(f.queries, sql)
					f.mu.Unlock()
					if !respond(wire, strings.ToLower(sql)) {
						return
					}
				}
			})
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		connections.Wait()
	})
	return f
}

func (f *startupWire) url() string {
	return "postgres://synthetic@" + f.addr + "/synthetic?sslmode=disable&default_query_exec_mode=simple_protocol"
}

func (f *startupWire) count(needle string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, query := range f.queries {
		if strings.Contains(strings.ToLower(query), needle) {
			count++
		}
	}
	return count
}

func protocolReady(wire *pgproto3.Backend) bool {
	wire.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	return wire.Flush() == nil
}

func protocolComplete(wire *pgproto3.Backend, tag string) bool {
	wire.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
	return protocolReady(wire)
}

func protocolFault(wire *pgproto3.Backend, code string) bool {
	wire.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: code, Message: fixtureSecret + "wrapped_postgres_error"})
	return protocolReady(wire)
}

func protocolDatabase(wire *pgproto3.Backend) bool {
	wire.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("current_database"), DataTypeOID: 25, DataTypeSize: -1}}})
	wire.Send(&pgproto3.DataRow{Values: [][]byte{[]byte("synthetic")}})
	return protocolComplete(wire, "SELECT 1")
}

func probeAllocationMigration(t *testing.T) {
	var locks int
	var lockMu sync.Mutex
	f := newStartupWire(t, func(wire *pgproto3.Backend, query string) bool {
		switch {
		case strings.Contains(query, "current_database()"):
			return protocolDatabase(wire)
		case strings.Contains(query, "pg_try_advisory_lock"):
			lockMu.Lock()
			locks++
			first := locks == 1
			lockMu.Unlock()
			if first {
				wire.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("acquired"), DataTypeOID: 16, DataTypeSize: 1}}})
				wire.Send(&pgproto3.DataRow{Values: [][]byte{[]byte("f")}})
				return protocolComplete(wire, "SELECT 1")
			}
			// Return no response. The next wire operation observes the
			// actual client connection ending after its deadline.
			return true
		default:
			return protocolComplete(wire, "OK")
		}
	})
	oldURL, oldString := dbURL, dbURLStr
	defer func() { dbURL, dbURLStr = oldURL, oldString }()
	dbURLStr = f.url()
	dbURL, _ = url.Parse(dbURLStr)
	defer func() {
		created, attempts, dropped, history := f.count("create database"), f.count("pg_try_advisory_lock"), f.count("drop database"), f.count("gorp_migrations")
		if created != 1 || attempts != 2 || dropped != 1 || history != 0 {
			t.Errorf("protocol sequence counts create=%d lock=%d drop=%d history=%d", created, attempts, dropped, history)
			return
		}
		t.Log("migration lock retried")
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	newStoppedHarness(t, ctx, "", nil, "", nil)
	t.Fatal("migration lock should prevent harness startup")
}

// Admission uses ExecParams. Consume extended query messages through Sync.
func receiveParams(wire *pgproto3.Backend) bool {
	for {
		next, err := wire.Receive()
		if err != nil {
			return false
		}
		if _, ok := next.(*pgproto3.Sync); ok {
			break
		}
	}
	wire.Send(&pgproto3.ParseComplete{})
	wire.Send(&pgproto3.BindComplete{})
	return true
}

func wirePool(ctx context.Context, raw string) (*app.ApplicationPool, error) {
	cfg, err := pgxpool.ParseConfig(raw)
	if err != nil {
		return nil, err
	}
	return app.NewApplicationPool(ctx, cfg)
}

func admitWire(wire *pgproto3.Backend, query string) bool {
	value := "t"
	if strings.Contains(query, "db_id::text") {
		value = "synthetic"
	}
	wire.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("result"), DataTypeOID: 25, DataTypeSize: -1}}})
	wire.Send(&pgproto3.DataRow{Values: [][]byte{[]byte(value)}})
	return protocolComplete(wire, "SELECT 1")
}

func probeApplicationFailure(t *testing.T, mode string) {
	f := newStartupWire(t, func(wire *pgproto3.Backend, query string) bool {
		if strings.Contains(query, "switchover_state") {
			if mode == "startup" {
				return admitWire(wire, query)
			}
			return true
		}
		return protocolFault(wire, "XX000")
	})
	pool, err := wirePool(t.Context(), f.url())
	if err != nil {
		t.Fatal("configure protocol application pool")
	}
	h := &Harness{
		t: t, appPool: pool,
		dropDatabase: func(ctx context.Context) error { return ctx.Err() },
	}
	defer h.closeResources()
	cfg := app.Defaults()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.LegacyLogger = log.NewLogger()
	cfg.LegacyLogger.SetOutput(io.Discard)
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	defer func() {
		checks := f.count("enum_switchover_state")
		if mode == "startup" && checks < 2 || mode != "startup" && checks != 1 {
			t.Error("missing actual database admission query")
		}
		t.Log("database admission query observed")
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()

	switch mode {
	case "construct":
		h.startBackend(ctx, cfg, pool)
	case "startup":
		defer func() {
			if f.count("-- ping") != 1 || h.backend == nil || h.started {
				t.Error("startup query or failure state was missing")
				return
			}
			t.Log("startup query observed")
			addr := strings.TrimPrefix(h.backend.URL(), "http://")
			h.closeResources()
			requireClosedSocket(t, addr)
		}()
		h.startBackend(ctx, cfg, pool)
	case "restart":
		// The old App owns a real listener before its Run starts. The
		// native companion test exercises the running predecessor.
		oldCtx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		oldWire := newStartupWire(t, admitWire)
		oldPool, err := wirePool(oldCtx, oldWire.url())
		if err != nil {
			t.Fatal("prepare predecessor pool")
		}
		defer oldPool.Close()
		old, err := app.NewApp(oldCtx, cfg, oldPool)
		if err != nil {
			t.Fatal("construct predecessor app")
		}
		h.backend, h.shutdownBackend, h.appCfg, h.started = old, old.Shutdown, cfg, true
		h.work = ctx
		defer requireClosedSocket(t, strings.TrimPrefix(old.URL(), "http://"))
		h.RestartGoAlertWithAppCfgHook(nil)
	}
	t.Fatal("application failure unexpectedly allowed startup")
}

func requireClosedSocket(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		_ = conn.Close()
		t.Error("application listener remained reachable")
		return
	}
	t.Log("application listener closed")
}

func probeTwilioJoin(t *testing.T) {
	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	tw := &twilioAssertionAPI{triggerFn: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		close(canceled)
		<-release
		return errors.New(fixtureSecret + "late_worker_result")
	}}
	h := &Harness{
		t: t, tw: tw, closeBudget: cleanupBudget{resources: 100 * time.Millisecond, drop: time.Second},
		dropDatabase: func(ctx context.Context) error { return ctx.Err() },
	}
	trigger := tw.triggerTimeout(t.Context())
	awaitTestSignal(t, started, "Twilio trigger did not enter")
	tw.stopTrigger(t, trigger)
	awaitTestSignal(t, canceled, "Twilio trigger did not receive cancellation")
	returned := make(chan struct{})
	go func() { h.closeResources(); close(returned) }()
	select {
	case <-trigger.done:
		t.Fatal("Twilio reported completion while callback remained blocked")
	case <-returned:
		t.Fatal("released database before late trigger")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	awaitTestSignal(t, returned, "cleanup did not finish")
	awaitTestSignal(t, trigger.done, "Twilio trigger did not exit after release")
	if trigger.err == nil {
		t.Fatal("late Twilio trigger failure was lost")
	}
	t.Log("late trigger exited")
}
