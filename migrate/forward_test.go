package migrate

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/migratetest"
)

func requireDownRetired(t *testing.T, ctx context.Context, m Connector, target string) {
	t.Helper()
	c, err := m(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	state := migratetest.Capture(t, ctx, c)
	probe := Connector(func(context.Context) (*pgx.Conn, error) { t.Fatal("Down connected"); return nil, nil })
	n, err := probe.Down(ctx, target)
	require.ErrorIs(t, err, ErrDownRetired)
	require.Zero(t, n)
	state.RequireEqual(t, migratetest.Capture(t, ctx, c))
	n, err = Down(ctx, "", target)
	require.ErrorIs(t, err, ErrDownRetired)
	require.Zero(t, n)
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
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	m := Connector(func(context.Context) (*pgx.Conn, error) { t.Fatal("unexpected connection"); return nil, nil })
	for _, ctx := range []context.Context{t.Context(), cancelled} {
		for _, name := range append(Names(), "", "unknown") {
			n, err := m.Down(ctx, name)
			require.ErrorIs(t, err, ErrDownRetired)
			require.Zero(t, n)
			n, err = Down(ctx, "invalid", name)
			require.ErrorIs(t, err, ErrDownRetired)
			require.Zero(t, n)
		}
		n, err := m.Up(ctx, "unknown")
		require.ErrorIs(t, err, ErrUnknownTarget)
		require.Zero(t, n)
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
