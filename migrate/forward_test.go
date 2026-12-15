package migrate

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/migratetest"
)

// Check both refusal and a subsequent exact repeat against the same snapshot.
func requireLowerTarget(t *testing.T, ctx context.Context, m Connector, target string) {
	t.Helper()
	c, err := m(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	state := migratetest.Capture(t, ctx, c)
	position := len(state["public.gorp_migrations"])
	require.Greater(t, position, 1)
	n, err := m.Up(ctx, target)
	require.ErrorIs(t, err, ErrLowerTarget)
	require.Zero(t, n)
	state.RequireEqual(t, migratetest.Capture(t, ctx, c))
	requireAdvance(t, ctx, m, Names()[position-1], 0)
	state.RequireEqual(t, migratetest.Capture(t, ctx, c))
}

func requireAdvance(t *testing.T, ctx context.Context, m Connector, target string, steps int) {
	t.Helper()
	n, err := m.Up(ctx, target)
	require.NoError(t, err)
	require.Equal(t, steps, n)
}

func requireSQLState(t *testing.T, err error, code string) *pgconn.PgError {
	t.Helper()
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	require.Equal(t, code, pg.Code)
	t.Logf("SQLSTATE=%s constraint=%s", pg.Code, pg.ConstraintName)
	return pg
}

func TestForwardOnlyRequests(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[Connector](), reflect.TypeFor[*Connector]()} {
		_, found := typ.MethodByName("Down")
		require.False(t, found)
	}
	for _, name := range append(Names(), "") {
		require.NoError(t, ValidateTarget(name))
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	m := Connector(func(context.Context) (*pgx.Conn, error) { t.Fatal("unexpected connection"); return nil, nil })
	for _, ctx := range []context.Context{t.Context(), cancelled} {
		n, err := m.Up(ctx, "unknown")
		require.ErrorIs(t, err, ErrUnknownTarget)
		require.Zero(t, n)
	}
}

// Compile clients in isolation. Never run a client, even if it unexpectedly builds.
func TestMigrationPublicAPI(t *testing.T) {
	for _, tc := range []struct{ name, calls, diagnostic string }{
		{"forward", "migrate.Up(ctx, url, target); c.Up(ctx, target)", ""},
		{"package", "migrate.Down(ctx, url, target)", "undefined: migrate.Down"},
		{"connector", "c.Down(ctx, target)", "c.Down undefined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "client.go")
			source := `package client
import (
    "context"
    "github.com/target/goalert/migrate"
)
func apply(ctx context.Context, c migrate.Connector, url, target string) {
    ` + tc.calls + `
}
`
			require.NoError(t, os.WriteFile(file, []byte(source), 0600))
			out, err := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(dir, "client.a"), file).CombinedOutput()
			if tc.diagnostic == "" {
				require.NoError(t, err, "%s", out)
				return
			}
			require.Error(t, err)
			require.Contains(t, string(out), tc.diagnostic)
			t.Logf("expected compiler diagnostic: %s", out)
		})
	}
}

type readFailure struct{}

func (readFailure) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestCompleteMigrationSQL(t *testing.T) {
	const header = "-- +migrate Up notransaction\n"
	for _, sql := range []string{"SELECT 2", "SELECT '" + strings.Repeat("x", 100000) + "'", "SELECT '" + strings.Repeat(strings.Repeat("x", 1000)+"\n", 70) + "'", `SELECT ';'';' AS "a;b"`, "/* ; /* ; */ */ SELECT 2 -- ; ignored\n", "DO $body$ BEGIN\n-- +migrate Down\nPERFORM ';';END;$body$"} {
		var m migration
		require.NoError(t, m.parse(strings.NewReader(header+"SELECT 1;"+sql+";SELECT 3;\n-- +migrate Down\nDROP TABLE old;")))
		require.True(t, m.Up.disableTx)
		require.False(t, m.Down.disableTx)
		require.Equal(t, []string{"SELECT 1", sql, "SELECT 3"}, m.Up.statements)
		require.Equal(t, []string{"DROP TABLE old"}, m.Down.statements)
	}
	for _, bad := range []string{"", "SELECT 1;", header, header + "-- only comment\n", header + header, header + "SELECT 1; /*", header + "SELECT 1;'bad", header + "SELECT 1;$$abc", header + "SELECT 1;\x00", header + "SELECT 1;\n--  +migrate Down\nDROP TABLE foo;", header + "SELECT 1;\n-- +migrate Down!\n", header + "SELECT 1;\n" + strings.Repeat("x", 8<<20)} {
		var m migration
		require.Error(t, m.parse(strings.NewReader(bad)))
	}
	var m migration
	err := m.parse(io.MultiReader(strings.NewReader(header+"SELECT 1;\n"), readFailure{}))
	require.True(t, errors.Is(err, io.ErrUnexpectedEOF))
	require.Empty(t, m.Up.statements)
}
