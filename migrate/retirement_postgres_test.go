package migrate

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/migratetest"
	audit "github.com/target/goalert/user/authsubjectdeleteaudit"
)

func seedRetirement(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	enforcementExec(t, ctx, db, `INSERT INTO users(id,name,role) VALUES(gen_random_uuid(),'Retained','user')`)
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, audit.Append(ctx, tx, asSchemaEvent(1<<53+1)))
	require.NoError(t, tx.Commit())
}

func requireRetired(t *testing.T, m Connector, c *pgx.Conn, before migratetest.State) {
	t.Helper()
	ctx := t.Context()
	checkForward(t, c, `SELECT NOT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relname LIKE 'switchover%')
 AND NOT EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace AND typname LIKE '%switchover%')
 AND (SELECT count(*) FROM gorp_migrations)=323
 AND (SELECT count(*) FROM ms_oncall_migration_provenance)=323`)
	require.NoError(t, m.VerifyAll(ctx))
	require.NoError(t, m.VerifyIsLatest(ctx))
	after := migratetest.Capture(t, ctx, c)
	require.NotEmpty(t, before["public.users"])
	require.NotEmpty(t, before["public.auth_subject_delete_audit_events"])
	for name, rows := range before {
		if !strings.HasPrefix(name, "public.") || name == "public.switchover_log" || name == "public.switchover_state" {
			continue
		}
		if name == "public.gorp_migrations" || name == "public.ms_oncall_migration_provenance" {
			require.Len(t, rows, 322)
			require.Subset(t, after[name], rows, name)
			continue
		}
		require.Contains(t, after, name)
		require.Equal(t, rows, after[name], name)
	}
	requireAdvance(t, ctx, m, "", 0)
	after.RequireEqual(t, migratetest.Capture(t, ctx, c))
}

func TestPostgresRetirement(t *testing.T) {
	ctx, db, sqlDB := boundedAuditDB(t, 322)
	m := Connector(db.Connect)
	c := forwardObserver(t, m)
	seedRetirement(t, ctx, sqlDB)
	plan, err := embeddedPlan()
	require.NoError(t, err)
	lock := strings.TrimSpace(plan[322].Up.statements[0])
	for _, tc := range []struct{ add, undo string }{
		{"INSERT INTO switchover_log(id,data) VALUES(1,'{}')", "DELETE FROM switchover_log"},
		{"CREATE SEQUENCE attached OWNED BY switchover_state.ok", "DROP SEQUENCE attached"},
	} {
		// Change the synthetic fixture between initial admission and table locking.
		var snapshot migratetest.State
		late := tracedConnector(db, beforeStatement{lock, func() {
			enforcementExec(t, ctx, sqlDB, tc.add)
			snapshot = migratetest.Capture(t, ctx, c)
		}})
		n, err := late.ApplyAll(ctx)
		require.Zero(t, n)
		require.ErrorIs(t, err, ErrSchemaMismatch)
		require.NotEmpty(t, snapshot)
		snapshot.RequireEqual(t, migratetest.Capture(t, ctx, c))
		enforcementExec(t, ctx, sqlDB, tc.undo)
	}
	before := migratetest.Capture(t, ctx, c)
	tx, err := sqlDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "LOCK TABLE switchover_log IN ACCESS SHARE MODE")
	require.NoError(t, err)
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	var steps int
	var result error
	go func() { defer close(done); steps, result = m.ApplyAll(request) }()
	require.Eventually(t, func() bool {
		var blocked bool
		return c.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE relation='switchover_log'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND mode='AccessExclusiveLock' AND NOT granted)`).Scan(&blocked) == nil && blocked
	}, 5*time.Second, 20*time.Millisecond)
	cancel()
	<-done
	require.ErrorIs(t, result, context.Canceled)
	require.Zero(t, steps)
	require.NoError(t, tx.Rollback())
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
	for _, tc := range []struct{ table, condition string }{
		{"gorp_migrations", "id <> '20261219001517-retire-database-switchover.sql'"},
		{"ms_oncall_migration_provenance", "canonical_position<=322"},
	} {
		enforcementExec(t, ctx, sqlDB, "ALTER TABLE "+tc.table+" ADD CONSTRAINT stop_registration CHECK("+tc.condition+")")
		failed := migratetest.Capture(t, ctx, c)
		n, err := m.ApplyAll(ctx)
		require.Zero(t, n)
		require.Equal(t, "stop_registration", requireSQLState(t, err, "23514").ConstraintName)
		failed.RequireEqual(t, migratetest.Capture(t, ctx, c))
		enforcementExec(t, ctx, sqlDB, "ALTER TABLE "+tc.table+" DROP CONSTRAINT stop_registration")
		before.RequireEqual(t, migratetest.Capture(t, ctx, c))
		t.Log("rollback after drops at", tc.table)
	}
	requireAdvance(t, ctx, m, "", 1)
	requireRetired(t, m, c, before)
	t.Log("late data and dependency blocked, lock cancellation observed, audit and business preserved on 322 to 323")
}
