package harness

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/retry"
	"github.com/target/goalert/test/smoke/migratetest"
)

func TestHarnessPGAdmission(t *testing.T) {
	const marker = "GOALERT_PGTEST_ADMISSION_PROBE"
	if probe := os.Getenv(marker); probe == "offline" {
		raw := os.Getenv("DB_URL")
		mode := os.Getenv(pgtest.ModeEnv)
		identity := os.Getenv(pgtest.IdentityEnv)
		var err error
		switch {
		case mode == "" && identity == "":
			_, err = pgtest.ParseURI(raw)
		case mode != pgtest.Isolated:
			err = pgtest.ErrIdentity
		default:
			_, err = pgtest.Admit(raw, identity)
		}
		if err != nil {
			panic("admit smoke database: " + safeDBError(err))
		}
		return
	}
	probe := os.Getenv(marker)
	if probe != "" {
		id, wire := newPrivateWire(t)
		useSyntheticAdmission(t, id)
		dials := 0
		if probe == "allocate" || probe == "migrate" || probe == "cleanup" {
			dials = 1
		}
		t.Cleanup(func() { requirePrivateWireCounts(t, wire, dials, dials) })
	}
	switch probe {
	case "derive":
		raw := DBURL("smoketest_derived")
		u, err := url.Parse(raw)
		require.NoError(t, err)
		query := u.Query()
		query.Set("host", query.Get("host")+",127.0.0.1")
		u.RawQuery = query.Encode()
		_, err = connectDatabase(t.Context(), u.String(), "smoketest_derived")
		require.ErrorIs(t, err, pgtest.ErrTarget)
		_, err = connectDatabase(t.Context(), raw, "smoketest_other")
		require.ErrorIs(t, err, pgtest.ErrTarget)
		return
	case "allocate":
		NewStoppedHarness(t, "", nil, "")
		t.Fatal("an identity mismatch must stop allocation")
	case "migrate":
		h := &Harness{t: t, dbURL: DBURL("smoketest_derived"), dbName: "smoketest_derived"}
		h.Migrate("")
		t.Fatal("an identity mismatch must stop migration")
	case "cleanup":
		h := &Harness{dbName: "smoketest_derived", allocatedDatabase: "smoketest_derived"}
		err := h.dropSmokeDatabase(t.Context())
		require.ErrorContains(t, err, pgtest.ErrInstance.Error())
		t.Log("cleanup refused mismatched cluster identity")
		return
	case "unowned":
		h := &Harness{dbName: "smoketest_other", allocatedDatabase: "smoketest_derived"}
		err := h.dropSmokeDatabase(t.Context())
		require.ErrorContains(t, err, pgtest.ErrTarget.Error())
		t.Log("cleanup refused unowned database")
		return
	}

	id, wire := newPrivateWire(t)
	other, otherWire := newPrivateWire(t)
	raw := id.URL(id.Database)
	encoded, err := json.Marshal(id)
	require.NoError(t, err)

	change := func(key, value string) string {
		t.Helper()
		u, err := url.Parse(raw)
		require.NoError(t, err)
		q := u.Query()
		q.Set(key, value)
		u.RawQuery = q.Encode()
		return u.String()
	}

	for _, tc := range []struct {
		name, url, mode, identity, env string
		want                           error
	}{
		{"incident-single-slash", strings.Replace(raw, ":///", ":/", 1), pgtest.Isolated, string(encoded), "", pgtest.ErrURI},
		{"legacy-single-slash", strings.Replace(raw, ":///", ":/", 1), "", "", "", pgtest.ErrURI},
		{"missing-url", "", pgtest.Isolated, string(encoded), "", pgtest.ErrURI},
		{"missing-identity", raw, pgtest.Isolated, "", "", pgtest.ErrIdentity},
		{"missing-mode", raw, "", string(encoded), "", pgtest.ErrIdentity},
		{"incomplete-identity", raw, pgtest.Isolated, `{"SocketDir":"/synthetic"}`, "", pgtest.ErrIdentity},
		{"wrong-socket", change("host", other.SocketDir), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"wrong-port", change("port", "5433"), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"wrong-user", change("user", "other_role"), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"wrong-database", id.URL("other_db"), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"other-transport", change("host", "127.0.0.1"), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"fallback", change("host", id.SocketDir+","+other.SocketDir), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"ssl-fallback", change("sslmode", "prefer"), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"duplicate-target", raw + "&host=127.0.0.1", pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"inherited-address", raw, pgtest.Isolated, string(encoded), "PGHOST=192.0.2.1", pgtest.ErrEnv},
		{"inherited-password", raw, pgtest.Isolated, string(encoded), "PGPASSWORD=synthetic_probe_secret", pgtest.ErrEnv},
		{"inherited-service", raw, pgtest.Isolated, string(encoded), "PGSERVICE=synthetic_probe_secret", pgtest.ErrEnv},
		{"inherited-passfile", raw, pgtest.Isolated, string(encoded), "PGPASSFILE=/synthetic_probe_secret", pgtest.ErrEnv},
		{"external-credential-source", change("passfile", "/synthetic_probe_secret"), pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"external-service-source", raw + "&service=fixture&servicefile=/synthetic_probe_secret", pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
		{"external-tls-source", raw + "&sslkey=/synthetic_probe_secret", pgtest.Isolated, string(encoded), "", pgtest.ErrTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, exit := privateAdmissionChild(t, marker, "offline", tc.url, tc.mode, tc.identity, tc.env)
			require.Equal(t, 2, exit, "init must refuse the input")
			require.True(t, strings.Contains(out, tc.want.Error()), "fixed admission diagnostic missing")
			t.Log("dial count=0 on both synthetic sockets")
			requirePrivateWireCounts(t, wire, 0, 0)
			requirePrivateWireCounts(t, otherWire, 0, 0)
		})
	}

	for _, tc := range []struct {
		mode, diagnostic string
		exit, dials      int
	}{
		{"derive", "PASS", 0, 0},
		{"unowned", "cleanup refused unowned database", 0, 0},
		{"allocate", "connect to db: " + pgtest.ErrInstance.Error(), 1, 1},
		{"migrate", "run migration: " + pgtest.ErrInstance.Error(), 1, 1},
		{"cleanup", "cleanup refused mismatched cluster identity", 0, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			out, exit := privateAdmissionChild(t, marker, tc.mode, "", "", "", "")
			require.Equal(t, tc.exit, exit, out)
			require.Contains(t, out, tc.diagnostic)
			t.Logf("verified dial count=%d, identity SELECT count=%d, other statements=0", tc.dials, tc.dials)
		})
	}
}

func newPrivateWire(t *testing.T) (pgtest.Identity, *startupWire) {
	t.Helper()
	return newPrivateWireWith(t, func(id pgtest.Identity, wire *pgproto3.Backend, query string) bool {
		if !strings.Contains(query, "pg_catalog.pg_control_system()") {
			return protocolFault(wire, "XX000")
		}
		return protocolIdentity(wire, id, id.Database, "123456788")
	})
}

func newPrivateWireWith(t *testing.T, respond func(pgtest.Identity, *pgproto3.Backend, string) bool) (pgtest.Identity, *startupWire) {
	t.Helper()
	// Use a short name independent of the active subtest name (Unix sockets
	// have a platform-dependent maximum length).
	path, err := os.MkdirTemp("", "pgsw-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(path)) })
	path, err = filepath.EvalSymlinks(path)
	require.NoError(t, err)
	id := pgtest.Identity{
		SocketDir: path, Port: 5432, User: "synthetic", Database: "postgres",
		SystemID: "123456789", Marker: "pgtest_0123456789abcdef0123456789abcdef",
	}
	ln, err := net.Listen("unix", filepath.Join(id.SocketDir, ".s.PGSQL.5432"))
	require.NoError(t, err)
	wire := newStartupWireListener(t, ln, func(wire *pgproto3.Backend, query string) bool {
		return respond(id, wire, query)
	})
	return id, wire
}

func protocolIdentity(wire *pgproto3.Backend, id pgtest.Identity, database, systemID string) bool {
	return protocolValues(wire, 25, systemID, id.Marker, database, id.User, "t")
}

func protocolValues(wire *pgproto3.Backend, oid uint32, values ...string) bool {
	fields := make([]pgproto3.FieldDescription, len(values))
	row := make([][]byte, len(values))
	for i, val := range values {
		fields[i] = pgproto3.FieldDescription{Name: []byte("fixture"), DataTypeOID: oid, DataTypeSize: -1}
		row[i] = []byte(val)
	}
	wire.Send(&pgproto3.RowDescription{Fields: fields})
	wire.Send(&pgproto3.DataRow{Values: row})
	return protocolComplete(wire, "SELECT 1")
}

const protectedDatabase = "smoketest_protected"

func TestHarnessPGProtectedConsumers(t *testing.T) {
	var identities atomic.Int32
	id, listener := newPrivateWireWith(t, func(id pgtest.Identity, wire *pgproto3.Backend, query string) bool {
		switch {
		case strings.Contains(query, "pg_catalog.pg_control_system()"):
			system := id.SystemID
			if identities.Add(1) > 3 {
				system = "123456788"
			}
			return protocolIdentity(wire, id, protectedDatabase, system)
		case strings.Contains(query, "pg_try_advisory_lock"):
			return protocolValues(wire, 16, "t")
		case strings.Contains(query, "set lock_timeout"), strings.Contains(query, "create table if not exists"), query == "begin", query == "rollback":
			return protocolComplete(wire, "OK")
		case strings.Contains(query, "pg_catalog.pg_my_temp_schema()"):
			return protocolValues(wire, 16, "f", "f", "t")
		case strings.Contains(query, "enum_switchover_state"):
			// The empty prefix has no historical database markers.
			return protocolValues(wire, 16, "t")
		case strings.Contains(query, "pg_catalog.pg_proc where pronamespace"):
			return protocolValues(wire, 16, "t")
		default:
			// Stop at the first real migration statement and at the first
			// Snapshot catalog query. This endpoint executes no SQL.
			return protocolFault(wire, "XX000")
		}
	})
	useSyntheticAdmission(t, id)
	probeProtectedConsumers(t, identities.Load)
	require.Equal(t, 1, listener.count("enum_switchover_state"))
	require.Equal(t, 1, listener.count("create table goalert_user"))
	require.Equal(t, 1, listener.count("set lock_timeout"))
	require.Equal(t, 1, listener.count("pg_try_advisory_lock"))
	require.Equal(t, 1, listener.count("pg_catalog.pg_extension"))
	require.Equal(t, 10, listener.count("pg_catalog.pg_control_system()"))
}

func useSyntheticAdmission(t *testing.T, id pgtest.Identity) {
	t.Helper()
	original, raw, originalFixture := privateDB, dbURLStr, syntheticFixture
	t.Cleanup(func() { privateDB, dbURLStr, syntheticFixture = original, raw, originalFixture })
	encoded, err := json.Marshal(id)
	require.NoError(t, err)
	dbURLStr = id.URL(id.Database)
	privateDB, err = pgtest.Admit(dbURLStr, string(encoded))
	require.NoError(t, err)
	syntheticFixture = true
}

func probeProtectedConsumers(t *testing.T, checks func() int32) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg, err := ConnConfig(protectedDatabase)
	require.NoError(t, err)
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol

	attempts := 0
	migrations := migrate.Connector(func(ctx context.Context) (*pgx.Conn, error) {
		conn, err := pgx.ConnectConfig(ctx, cfg)
		attempts++
		if err != nil || attempts != 1 {
			return conn, err
		}
		if err := conn.Close(ctx); err != nil {
			return nil, err
		}
		return nil, retry.TemporaryError(errors.New("synthetic connection interrupted before migration"))
	})
	_, err = migrations.Up(ctx, migrate.Names()[0])
	require.ErrorContains(t, err, "SQLSTATE XX000")
	require.Equal(t, 2, attempts)

	pool, err := OpenPool(ctx, protectedDatabase)
	require.NoError(t, err)
	defer pool.Close()
	_, err = migratetest.NewSnapshotTables(ctx, pool, "fixture")
	require.ErrorContains(t, err, "SQLSTATE XX000")
	pool.Reset()
	_, err = migratetest.NewSnapshotTables(ctx, pool, "fixture")
	require.ErrorIs(t, err, pgtest.ErrInstance)

	_, err = Migrations(protectedDatabase).Up(ctx, migrate.Names()[0])
	require.ErrorIs(t, err, pgtest.ErrInstance)
	before := checks()
	// Invalid input never reaches the connector. Valid Up and both version checks must verify the instance.
	n, err := Migrations(protectedDatabase).Up(ctx, "unknown")
	require.ErrorIs(t, err, migrate.ErrUnknownTarget)
	require.Zero(t, n)
	require.Equal(t, before, checks())
	require.ErrorIs(t, Migrations(protectedDatabase).VerifyAll(ctx), pgtest.ErrInstance)
	require.Equal(t, before+1, checks())
	require.ErrorIs(t, Migrations(protectedDatabase).VerifyIsLatest(ctx), pgtest.ErrInstance)
	_, err = Connect(ctx, protectedDatabase)
	require.ErrorIs(t, err, pgtest.ErrInstance)
	db, err := OpenDB(protectedDatabase)
	require.NoError(t, err)
	defer db.Close()
	require.ErrorIs(t, db.PingContext(ctx), pgtest.ErrInstance)
	_, err = NewMockTime(ctx, protectedDatabase)
	require.ErrorIs(t, err, pgtest.ErrInstance)
}

func privateAdmissionChild(t *testing.T, marker, probe, raw, mode, identity, suspect string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHarnessPGAdmission$", "-test.v", "-test.timeout=8s")
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if key != "DB_URL" && key != marker && !strings.HasPrefix(key, "PG") && !strings.HasPrefix(key, "GOALERT_PGTEST_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, marker+"="+probe)
	if raw != "" {
		cmd.Env = append(cmd.Env, "DB_URL="+raw)
	}
	if mode != "" {
		cmd.Env = append(cmd.Env, pgtest.ModeEnv+"="+mode)
	}
	if identity != "" {
		cmd.Env = append(cmd.Env, pgtest.IdentityEnv+"="+identity)
	}
	if suspect != "" {
		cmd.Env = append(cmd.Env, suspect)
	}
	output, _ := cmd.CombinedOutput()
	require.NoError(t, ctx.Err())
	require.NotNil(t, cmd.ProcessState)
	require.False(t, strings.Contains(string(output), "synthetic_probe_secret") || strings.Contains(string(output), "postgresql://"),
		"database admission logged a test credential or URL")
	return string(output), cmd.ProcessState.ExitCode()
}

func requirePrivateWireCounts(t *testing.T, wire *startupWire, dials, identities int) {
	t.Helper()
	wire.mu.Lock()
	defer wire.mu.Unlock()
	require.Equal(t, dials, wire.dials, "actual Unix socket connections")
	require.Len(t, wire.queries, identities, "unexpected statement reached the synthetic cluster")
	for _, query := range wire.queries {
		require.Contains(t, query, "pg_catalog.pg_control_system()", "only an identity check may reach the synthetic cluster")
	}
}
