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

// The immutable test helper lets index and generated expressions accept a
// text argument while deferring the lookup until a row is written.
const consumerSetup = `
CREATE FUNCTION inspect_size(text, int) RETURNS bigint LANGUAGE plpgsql IMMUTABLE AS
$$ BEGIN RETURN pg_relation_size($1::regclass) + $2; END $$;
CREATE FUNCTION accept_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
`

type retirementConsumer struct{ name, create, use, undo string }

func retirementConsumers(toast, database string) []retirementConsumer {
	const privilege = "has_table_privilege('public.switchover_log','SELECT')"
	const write = "INSERT INTO report VALUES(1)"
	const size = "inspect_size('public.switchover_log', i)"
	const drop = "DROP TABLE report"
	return []retirementConsumer{
		{"view", "CREATE VIEW report AS SELECT " + privilege + " AS ok", "SELECT ok FROM report", "DROP VIEW report"},
		{"default", "CREATE TABLE report(ok bool DEFAULT has_table_privilege('public.switchover_state','SELECT'))", "INSERT INTO report DEFAULT VALUES RETURNING ok", drop},
		{"body", "CREATE FUNCTION report() RETURNS boolean LANGUAGE sql RETURN " + privilege, "SELECT report()", "DROP FUNCTION report()"},
		{"index-name", "CREATE VIEW report AS SELECT pg_relation_size('public.switchover_log_pkey'::text::regclass) AS bytes", "SELECT bytes FROM report", "DROP VIEW report"},
		{"size-default", "CREATE TABLE report(bytes bigint DEFAULT pg_relation_size('public.switchover_log'::text::regclass))", "INSERT INTO report DEFAULT VALUES RETURNING bytes", drop},
		{"parameter", "CREATE FUNCTION report(i regclass DEFAULT 'public.switchover_state_pkey'::text::regclass) RETURNS bigint LANGUAGE sql AS 'SELECT pg_relation_size($1)'", "SELECT report()", "DROP FUNCTION report(regclass)"},
		{"no-inherit", "ALTER TABLE switchover_state DROP CONSTRAINT switchover_state_ok_check, ADD CONSTRAINT switchover_state_ok_check CHECK(ok) NO INHERIT", "SELECT ok FROM switchover_state", "ALTER TABLE switchover_state DROP CONSTRAINT switchover_state_ok_check, ADD CONSTRAINT switchover_state_ok_check CHECK(ok)"},
		{"materialized", "CREATE MATERIALIZED VIEW report AS SELECT " + privilege + " AS ok", "REFRESH MATERIALIZED VIEW report", "DROP MATERIALIZED VIEW report"},
		{"check", `CREATE TABLE report(i int CHECK(has_table_privilege(' "public" . "switchover_log" ','SELECT')))`, write, drop},
		{"domain", "CREATE DOMAIN report AS int CHECK(" + privilege + ")", "SELECT 1::report", "DROP DOMAIN report"},
		{"domain-default", "CREATE DOMAIN flag AS bool DEFAULT " + privilege + "; CREATE TABLE report(ok flag)", "INSERT INTO report DEFAULT VALUES RETURNING ok", drop + "; DROP DOMAIN flag"},
		{"generated", "CREATE TABLE report(i int, bytes bigint GENERATED ALWAYS AS (" + size + ") STORED)", write, drop},
		{"expression", "CREATE TABLE report(i int); CREATE INDEX ON report((" + size + "))", write, drop},
		{"predicate", "CREATE TABLE report(i int); CREATE INDEX ON report(i) WHERE " + size + ">=0", write, drop},
		{"rule", "CREATE TABLE report(i int); CREATE RULE inspect AS ON INSERT TO report DO ALSO SELECT " + privilege, write, drop},
		{"policy", "CREATE TABLE report(i int); INSERT INTO report VALUES(1); ALTER TABLE report ENABLE ROW LEVEL SECURITY; CREATE POLICY inspect ON report USING (" + privilege + ")", "SET LOCAL ROLE pg_read_all_data; SELECT * FROM report", drop},
		{"policy-check", "CREATE TABLE report(i int); ALTER TABLE report ENABLE ROW LEVEL SECURITY; CREATE POLICY inspect ON report FOR INSERT WITH CHECK (has_table_privilege('public.switchover_log','INSERT'))", "SET LOCAL ROLE pg_write_all_data; " + write, drop},
		{"trigger", "CREATE TABLE report(i int); CREATE TRIGGER inspect BEFORE INSERT ON report FOR EACH ROW WHEN (" + privilege + ") EXECUTE FUNCTION accept_row()", write, drop},
		{"partition", "CREATE TABLE report(i int) PARTITION BY LIST ((" + size + ")); CREATE TABLE part PARTITION OF report DEFAULT", write, drop},
		{"statistics", "CREATE TABLE report(i int); INSERT INTO report VALUES(1); CREATE STATISTICS inspect ON (" + size + ") FROM report", "ANALYZE report", drop},
		{"row-array", `CREATE VIEW report AS SELECT 'public."switchover_state"[]'::text::regtype AS t`, "SELECT t FROM report", "DROP VIEW report"},
		{"enum", "CREATE VIEW report AS SELECT 'PUBLIC.ENUM_SWITCHOVER_STATE'::text::regtype AS t", "SELECT t FROM report", "DROP VIEW report"},
		{"array-keyword", "CREATE VIEW report AS SELECT 'enum_switchover_state ARRAY'::text::regtype AS t", "SELECT t FROM report", "DROP VIEW report"},
		{"array-size", "CREATE VIEW report AS SELECT 'public.switchover_log[100]'::text::regtype AS t", "SELECT t FROM report", "DROP VIEW report"},
		{"type-comment", "CREATE VIEW report AS SELECT 'public.switchover_state /*identifier*/'::text::regtype AS t", "SELECT t FROM report", "DROP VIEW report"},
		{"array-cast", "CREATE VIEW report AS SELECT '{switchover_state}'::text[]::regtype[] AS t", "SELECT t FROM report", "DROP VIEW report"},
		{"qualified", "CREATE VIEW report AS SELECT has_table_privilege('" + database + ".public.switchover_log','SELECT') AS ok", "SELECT ok FROM report", "DROP VIEW report"},
		{"other-schema", "CREATE SCHEMA reporting; CREATE VIEW reporting.report AS SELECT " + privilege + " AS ok", "SELECT ok FROM reporting.report", "DROP VIEW reporting.report; DROP SCHEMA reporting"},
		{"deferred-key", "ALTER TABLE switchover_log DROP CONSTRAINT switchover_log_pkey, ADD PRIMARY KEY(id) DEFERRABLE", "SELECT count(*) FROM switchover_log", "ALTER TABLE switchover_log DROP CONSTRAINT switchover_log_pkey, ADD PRIMARY KEY(id)"},
		{"unvalidated", "ALTER TABLE switchover_state DROP CONSTRAINT switchover_state_ok_check, ADD CONSTRAINT switchover_state_ok_check CHECK(ok) NOT VALID", "SELECT ok FROM switchover_state", "ALTER TABLE switchover_state VALIDATE CONSTRAINT switchover_state_ok_check"},
		{"trigger-argument", "CREATE TABLE report(i int); CREATE FUNCTION log_usage() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_relation_size(TG_ARGV[0]::regclass); RETURN NEW; END $$; CREATE TRIGGER inspect BEFORE INSERT ON report FOR EACH ROW EXECUTE FUNCTION log_usage('public.switchover_log')", write, drop + "; DROP FUNCTION log_usage()"},
		{"address", "CREATE VIEW report AS SELECT * FROM pg_get_object_address('table','{public,switchover_log}','{}')", "SELECT * FROM report", "DROP VIEW report"},
		{"argument-type", "CREATE FUNCTION type_number(text) RETURNS oid LANGUAGE sql AS $$ SELECT $1::regtype::oid $$; CREATE TABLE report(i oid DEFAULT type_number('public.switchover_state[]'))", "INSERT INTO report DEFAULT VALUES RETURNING i", drop + "; DROP FUNCTION type_number(text)"},
		{"source-prose", "CREATE FUNCTION report() RETURNS bigint LANGUAGE sql AS $$ /* application's log */ SELECT count(*) FROM public.switchover_log WHERE data->>'type' IS NOT NULL $$", "SELECT report()", "DROP FUNCTION report()"},
		{"quoted-literal", `CREATE FUNCTION report() RETURNS bigint LANGUAGE sql AS $$ SELECT count(*) FROM public.U&"switch\006Fver_log" $$`, "SELECT report()", "DROP FUNCTION report()"},
		{"type-qualification", "CREATE TABLE report(i regtype DEFAULT 'public./*row*/switchover_log[]'::text::regtype)", "INSERT INTO report DEFAULT VALUES", drop},
		{"type-lookup", "CREATE VIEW report AS SELECT '/*resource*/ public.switchover_log'::text::regtype AS typ", "SELECT * FROM report", "DROP VIEW report"},
		{"source-custom", "CREATE FUNCTION report() RETURNS bigint LANGUAGE sql AS $$ SELECT count(*) FROM public.U&\"switch!006Fver_log\" UESCAPE '!' $$", "SELECT report()", "DROP FUNCTION report()"},
		{"source-escape", "CREATE FUNCTION report() RETURNS boolean LANGUAGE sql AS $$ SELECT has_table_privilege(E'public.switch\\u006Fver_log','SELECT') $$", "SELECT report()", "DROP FUNCTION report()"},
		{"continued", "CREATE FUNCTION report() RETURNS boolean LANGUAGE sql AS $$ SELECT has_table_privilege('public.switch'\n'over_log','SELECT') $$", "SELECT report()", "DROP FUNCTION report()"},
		{"dollar", "CREATE FUNCTION report() RETURNS bigint LANGUAGE sql AS $$ SELECT count(*) FROM switchover_log WHERE data::text <> $tag$--text$tag$ $$", "SELECT report()", "DROP FUNCTION report()"},
		{"fixed-command", "CREATE FUNCTION report() RETURNS bigint LANGUAGE plpgsql AS $$ DECLARE n bigint; BEGIN EXECUTE 'SELECT count(*) FROM public.switchover_log' INTO n; RETURN n; END $$", "SELECT report()", "DROP FUNCTION report()"},
		{"array-type", "CREATE VIEW report AS SELECT '{\"\\\"public\\\".\\\"switchover_log\\\"\"}'::text[]::regtype[] AS typ", "SELECT * FROM report", "DROP VIEW report"},
		{"array-class", "CREATE TABLE report(i regclass[] DEFAULT '{\"public.\\\"switchover_state_pkey\\\"\"}'::text[]::regclass[])", "INSERT INTO report DEFAULT VALUES", drop},
		{"array-unquoted", "CREATE VIEW report AS SELECT '{public.switchover_log}'::text[]::regclass[] AS rel", "SELECT * FROM report", "DROP VIEW report"},
		{"comment-nested", "CREATE VIEW report AS SELECT 'public. /*before /*note*/ after*/ switchover_log[]'::text::regtype AS typ", "SELECT * FROM report", "DROP VIEW report"},
		{"toast", "CREATE VIEW report AS SELECT pg_relation_size('" + toast + "'::text::regclass) AS bytes", "SELECT bytes FROM report", "DROP VIEW report"},
	}
}

func callConsumer(ctx context.Context, c *pgx.Conn, stmt string) error {
	tx, err := c.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, stmt)
	return err
}

func TestPostgresRetirementConsumers(t *testing.T) {
	for _, pos := range []int{321, 322} {
		ctx, db, sqlDB := boundedAuditDB(t, pos)
		m := Connector(db.Connect)
		c := forwardObserver(t, m)
		seedRetirement(t, ctx, sqlDB)
		enforcementExec(t, ctx, sqlDB, consumerSetup)
		var toast, database string
		require.NoError(t, c.QueryRow(ctx, `SELECT indexrelid::regclass::text, current_database() FROM pg_index
 WHERE indrelid=(SELECT reltoastrelid FROM pg_class WHERE oid='switchover_log'::regclass)`).Scan(&toast, &database))
		for _, tc := range retirementConsumers(toast, database) {
			// Each case reuses the name report with a different row type.
			require.NoError(t, c.DeallocateAll(ctx))
			enforcementExec(t, ctx, sqlDB, tc.create)
			require.NoError(t, callConsumer(ctx, c, tc.use), tc.name)
			before := migratetest.Capture(t, ctx, c)
			require.Len(t, before["public.gorp_migrations"], pos)
			require.Len(t, before["public.ms_oncall_migration_provenance"], pos)
			require.NotEmpty(t, before["public.users"])
			require.NotEmpty(t, before["public.auth_subject_delete_audit_events"])
			n, err := m.ApplyAll(ctx)
			require.Zero(t, n, tc.name)
			require.ErrorIs(t, err, ErrSchemaMismatch, tc.name)
			require.NotContains(t, err.Error(), "has_table_privilege")
			before.RequireEqual(t, migratetest.Capture(t, ctx, c))
			require.NoError(t, callConsumer(ctx, c, tc.use), tc.name)
			t.Logf("consumer=%s prefix=%d steps=0 ledgers=%d/%d snapshot=equal before=ok after=ok error=%v", tc.name, pos, pos, pos, err)
			enforcementExec(t, ctx, sqlDB, tc.undo)
		}

		// The catalog scan must neither call the routine nor mistake prose or
		// a longer identifier for a retired object.
		enforcementExec(t, ctx, sqlDB, `
CREATE SCHEMA external_log;
CREATE TABLE external_log.switchover_log_pkey(i int);
CREATE VIEW report AS SELECT has_table_privilege('public.users','SELECT') AS ok,
 pg_relation_size('external_log.switchover_log_pkey'::text::regclass) AS bytes,
 'former switchover_log was optional' AS info;
CREATE TABLE switchover_log_archive(note text DEFAULT 'prior switchover_log is retired');
CREATE FUNCTION report(i regclass DEFAULT 'public.users'::text::regclass) RETURNS text LANGUAGE sql
 AS $$ SELECT 'text about switchover_state' FROM switchover_log_archive $$;
CREATE FUNCTION no_call() RETURNS int LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'unexpected call'; END $$;
CREATE FUNCTION ordinary() RETURNS boolean LANGUAGE sql AS $$
 SELECT '2026' ~ '\d+' AND U&'h\0065llo'='hello' /* 'public.switchover_log' was replaced */
$$;
CREATE VIEW names AS SELECT '{"\"public\".\"users\""}'::text[]::regtype[] AS types;
CREATE VIEW unused AS SELECT no_call();`)
		before := migratetest.Capture(t, ctx, c)
		requireAdvance(t, ctx, m, "", 323-pos)
		require.NoError(t, m.VerifyAll(ctx))
		after := migratetest.Capture(t, ctx, c)
		for _, k := range []string{"public.users", "public.auth_subject_delete_audit_events"} {
			require.Equal(t, before[k], after[k])
		}
		checkForward(t, c, "SELECT ok AND bytes>=0 AND info='former switchover_log was optional' FROM report")
		checkForward(t, c, "INSERT INTO switchover_log_archive DEFAULT VALUES RETURNING note='prior switchover_log is retired'")
		checkForward(t, c, "SELECT report()='text about switchover_state'")
		checkForward(t, c, "SELECT ordinary()")
		checkForward(t, c, "SELECT types[1]='public.users'::regtype FROM names")
		t.Logf("readmitted=%d steps=%d users-view=ok unrelated-defaults=ok prose=ok escapes-comments=ok unrelated-array=ok no-call=ok business-audit=equal", pos, 323-pos)
	}
}

type retirementLockTrace struct {
	beforeStatement
	checked func(uint32)
}

func (r retirementLockTrace) TraceQueryStart(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if d.SQL == retirementCatalog {
		r.checked(c.PgConn().PID())
	}
	return r.beforeStatement.TraceQueryStart(ctx, c, d)
}

func TestPostgresRetirementRecheck(t *testing.T) {
	plan, err := embeddedPlan()
	require.NoError(t, err)
	for _, pos := range []int{321, 322} {
		ctx, db, sqlDB := boundedAuditDB(t, pos)
		m := Connector(db.Connect)
		c := forwardObserver(t, m)
		seedRetirement(t, ctx, sqlDB)
		var snapshot migratetest.State
		var locks []int
		late := tracedConnector(db, retirementLockTrace{
			beforeStatement: beforeStatement{strings.TrimSpace(plan[322].Up.statements[0]), func() {
				require.Equal(t, []int{0}, locks)
				enforcementExec(t, ctx, sqlDB, "CREATE VIEW report AS SELECT has_table_privilege('public.switchover_log','SELECT') AS ok")
				checkForward(t, c, "SELECT ok FROM report")
				snapshot = migratetest.Capture(t, ctx, c)
			}},
			checked: func(pid uint32) {
				var count int
				require.NoError(t, c.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE pid=$1 AND granted AND mode='AccessExclusiveLock'
 AND relation IN ('switchover_state'::regclass,'switchover_log'::regclass)`, pid).Scan(&count))
				locks = append(locks, count)
			},
		})
		n, err := late.ApplyAll(ctx)
		require.Equal(t, 322-pos, n)
		require.ErrorIs(t, err, ErrSchemaMismatch)
		require.Equal(t, []int{0, 2}, locks)
		require.Len(t, snapshot["public.gorp_migrations"], 322)
		require.Len(t, snapshot["public.ms_oncall_migration_provenance"], 322)
		snapshot.RequireEqual(t, migratetest.Capture(t, ctx, c))
		checkForward(t, c, "SELECT ok FROM report")
		enforcementExec(t, ctx, sqlDB, "DROP VIEW report")
		requireAdvance(t, ctx, m, "", 1)
		require.NoError(t, late.VerifyAll(ctx))
		require.NoError(t, late.VerifyIsLatest(ctx))
		requireAdvance(t, ctx, late, "", 0)
		require.Equal(t, []int{0, 2}, locks)
		t.Logf("late=%d locks=%v steps=%d ledgers=322/322 snapshot=equal before=ok after=ok readmitted=323 latest-scans=0", pos, locks, n)
	}
}
