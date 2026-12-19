package migrate

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/test/smoke/migratetest"
)

func requireQuarantined(t *testing.T, m Connector, applied int) {
	t.Helper()
	names := Names()
	targets := []string{names[applied-1], names[applied-2], ""}
	if applied < len(names) {
		targets = append(targets, names[applied])
	}
	requireBlocked(t, m, ErrSchemaMismatch, targets...)
}

// Execute only a known durable prefix of the embedded SQL in a new private
// fixture. Close that session and examine the result from a new one. Never
// synthesize success by writing either ledger.
func interruptedStep(t *testing.T, pos, units int) {
	t.Helper()
	ctx, db, _ := boundedAuditDB(t, pos-1)
	m := Connector(db.Connect)
	requireAdvance(t, ctx, m, Names()[pos-2], 0)
	plan, err := embeddedPlan()
	require.NoError(t, err)
	up := plan[pos-1].Up
	require.True(t, up.disableTx)
	c := forwardObserver(t, m)
	before := migratetest.Capture(t, ctx, c)
	for _, stmt := range up.statements[:units] {
		_, err := c.Exec(ctx, stmt)
		require.NoError(t, err)
	}
	require.Equal(t, byte('I'), c.PgConn().TxStatus())
	require.NoError(t, c.Close(ctx))
	observer := forwardObserver(t, m)
	after := migratetest.Capture(t, ctx, observer)
	require.Equal(t, before["public.gorp_migrations"], after["public.gorp_migrations"])
	require.NotEqual(t, before, after)
	require.NoError(t, observer.Close(ctx))
	requireQuarantined(t, m, pos-1)
	t.Logf("position %d after %d units: committed residual rejected without changes", pos, units)
}

func TestPostgresInterruptedEnums(t *testing.T) {
	for _, pos := range []int{67, 70, 88, 90, 93, 96, 102, 172, 173, 187, 190, 193, 195, 197, 208, 212, 219, 228, 229, 230, 235, 238, 245, 249, 252, 258, 259, 271} {
		interruptedStep(t, pos, 1)
	}
	for _, n := range []int{2, 3, 4} {
		interruptedStep(t, 67, n)
	}
}

func TestPostgresInterruptedObjects(t *testing.T) {
	for _, tc := range []struct{ pos, units int }{
		{151, 1}, {151, 10}, {152, 5}, {152, 9}, {157, 2}, {158, 2}, {159, 2}, {160, 2}, {161, 2},
		{164, 4}, {172, 2}, {173, 2}, {180, 1}, {180, 36}, {215, 1}, {215, 9}, {216, 1}, {230, 2}, {258, 2},
	} {
		interruptedStep(t, tc.pos, tc.units)
	}
}

// An exclusion constraint can have the same name, method, key and even
// deparsed index definition, while forbidding overlapping schedules.
const excludeOverlap = `ALTER TABLE public.schedule_on_call_users ADD CONSTRAINT idx_sched_oncall_times
	EXCLUDE USING spgist ((tstzrange(start_time,end_time)) WITH &&)`

func TestPostgresRegisteredObjects(t *testing.T) {
	for _, tc := range []struct {
		pos    int
		damage string
	}{
		{70, "ALTER TYPE enum_alert_source ADD VALUE 'unexpected' BEFORE 'email'"},
		{84, `INSERT INTO escalation_policies(id,name) VALUES(gen_random_uuid(),'Recovery');
			INSERT INTO services(id,name,escalation_policy_id) SELECT gen_random_uuid(),'Recovery',id FROM escalation_policies;
			INSERT INTO alerts(service_id,description) SELECT id,'Recovery' FROM services;
			ALTER TABLE process_alerts DISABLE TRIGGER trg_disable_old_alert_processing;
			INSERT INTO process_alerts(alert_id) SELECT id FROM alerts;
			ALTER TABLE process_alerts ENABLE TRIGGER trg_disable_old_alert_processing`},
		{151, "ALTER TABLE user_last_alert_log ALTER COLUMN id DROP DEFAULT"},
		{151, "ALTER SEQUENCE user_favorites_id_seq OWNED BY NONE"},
		{151, "ALTER TABLE rotation_state DROP CONSTRAINT rotation_state_uniq_id"},
		{152, "ALTER TABLE users DISABLE TRIGGER zz_99_users_change_log"},
		{164, "DROP TRIGGER zz_99_labels_change_log ON labels"},
		{172, "DELETE FROM engine_processing_versions WHERE type_id='cleanup'"},
		{173, "ALTER TABLE alert_logs DROP CONSTRAINT alert_logs_sub_channel_id_fkey"},
		{179, "DROP TRIGGER zz_99_config_change_log ON config"},
		{216, "DROP INDEX public.idx_sched_oncall_times; " + excludeOverlap},
		{216, "DROP INDEX idx_sched_oncall_times; CREATE INDEX idx_sched_oncall_times ON schedule_on_call_users USING spgist (tstzrange(start_time,end_time)) WHERE false"},
		{230, "UPDATE engine_processing_versions SET version=2 WHERE type_id='compat'"},
		{258, "DELETE FROM engine_processing_versions WHERE type_id='signals'"},
		{318, "UPDATE engine_processing_versions SET version=2 WHERE type_id='signals'"},
		{319, "INSERT INTO engine_processing_versions(type_id) VALUES('compat')"},
		{322, "UPDATE engine_processing_versions SET version=2 WHERE type_id='cleanup'"},
		{323, "UPDATE engine_processing_versions SET version=2 WHERE type_id='cleanup'"},
		{323, "CREATE TABLE switchover_log (id bigint)"},
	} {
		ctx, db, sqlDB := boundedAuditDB(t, tc.pos)
		requireAdvance(t, ctx, db.Connect, Names()[tc.pos-1], 0)
		enforcementExec(t, ctx, sqlDB, tc.damage)
		requireQuarantined(t, db.Connect, tc.pos)
		t.Logf("position %d: registered object contradiction rejected", tc.pos)
	}
}

func TestPostgresQueueRegistration(t *testing.T) {
	ctx, db, sqlDB := boundedAuditDB(t, 83)
	m := Connector(db.Connect)
	c := forwardObserver(t, m)
	checkForward(t, c, "SELECT NOT EXISTS(TABLE process_alerts)")
	before := migratetest.Capture(t, ctx, c)
	enforcementExec(t, ctx, sqlDB, fmt.Sprintf("ALTER TABLE gorp_migrations ADD CONSTRAINT stop_record CHECK(id<>'%s')", mustEmbeddedHistory().entries[83].ID))
	n, err := m.Up(ctx, Names()[83])
	require.Zero(t, n)
	require.Equal(t, "stop_record", requireSQLState(t, err, "23514").ConstraintName)
	enforcementExec(t, ctx, sqlDB, "ALTER TABLE gorp_migrations DROP CONSTRAINT stop_record")
	// The empty queue is a legal pre-state too. Compare the entire fixture
	// before allowing a fresh request.
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
	requireAdvance(t, ctx, m, Names()[82], 0)
	requireAdvance(t, ctx, m, Names()[83], 1)
	checkForward(t, c, "SELECT NOT EXISTS(TABLE process_alerts)")
}

func TestPostgresSearchIndexTargets(t *testing.T) {
	plan, err := embeddedPlan()
	require.NoError(t, err)
	builds := plan[214].Up.statements
	require.Len(t, builds, 10)
	for _, build := range builds {
		idx := strings.Fields(build)[6]
		require.True(t, strings.HasPrefix(idx, "idx_search_"))
		ctx, db, sqlDB := boundedAuditDB(t, 215)
		requireAdvance(t, ctx, db.Connect, Names()[214], 0)
		enforcementExec(t, ctx, sqlDB, "DROP INDEX "+pgx.Identifier{"public", idx}.Sanitize())
		requireQuarantined(t, db.Connect, 215)
		t.Logf("missing registered index %s rejected", idx)
	}
}

// Interrupt a real concurrent build after the catalog row has committed.
// A writer holds it at the first wait. Cancel only this fixture's observed
// waiting backend, then join the builder before releasing the writer.
func interruptBuild(t *testing.T, m Connector, table, idx, build string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	writer, builder, observer := forwardObserver(t, m), forwardObserver(t, m), forwardObserver(t, m)
	tx, err := writer.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(ctx, "LOCK TABLE "+pgx.Identifier{"public", table}.Sanitize()+" IN ROW EXCLUSIVE MODE")
	require.NoError(t, err)
	pid := builder.PgConn().PID()
	done := make(chan error, 1)
	go func() {
		_, err := builder.Exec(ctx, build)
		done <- err
	}()
	stopped := false
	for !stopped && ctx.Err() == nil {
		err = observer.QueryRow(ctx, `SELECT CASE WHEN EXISTS (
			SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid=$1 AND wait_event_type='Lock'
			AND EXISTS (SELECT FROM pg_index WHERE indexrelid=to_regclass($2) AND NOT indisvalid AND NOT indisready)
		) THEN pg_cancel_backend($1) ELSE false END`, pid, "public."+idx).Scan(&stopped)
		if err != nil || stopped {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !stopped {
		cancel()
	}
	result := <-done
	require.NoError(t, err)
	require.True(t, stopped)
	_ = requireSQLState(t, result, "57014")
	require.NoError(t, tx.Rollback(ctx))
	checkForward(t, observer, `SELECT NOT indisvalid AND NOT indisready AND indislive FROM pg_index
		WHERE indexrelid=to_regclass($1) AND indrelid=to_regclass($2)`, "public."+idx, "public."+table)
}

func TestPostgresInvalidIndexes(t *testing.T) {
	plan, err := embeddedPlan()
	require.NoError(t, err)
	for _, tc := range []struct {
		pos, unit  int
		table, idx string
	}{
		{158, 2, "alerts", "idx_alert_service_id"},
		{215, 10, "users", "idx_search_users_name_eng"},
		{216, 1, "schedule_on_call_users", "idx_sched_oncall_times"},
	} {
		for _, applied := range []int{tc.pos - 1, tc.pos, len(Names())} {
			ctx, db, sqlDB := boundedAuditDB(t, applied)
			requireAdvance(t, ctx, db.Connect, Names()[applied-1], 0)
			if applied >= tc.pos {
				// Start from a genuinely migrated fixture. Replace only its
				// healthy index with the interrupted build, retaining the ledger.
				enforcementExec(t, ctx, sqlDB, "DROP INDEX "+pgx.Identifier{"public", tc.idx}.Sanitize())
			}
			interruptBuild(t, db.Connect, tc.table, tc.idx, plan[tc.pos-1].Up.statements[tc.unit-1])
			requireQuarantined(t, db.Connect, applied)
			t.Logf("invalid %s at %d rejected and preserved", tc.idx, applied)
		}
	}
}

// Inject a competing definition after admission, just before the historical
// IF NOT EXISTS. The executor must still refuse to register the step.
type beforeStatement struct {
	stmt   string
	inject func()
}

func (b beforeStatement) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(strings.TrimSpace(d.SQL), b.stmt) {
		b.inject()
	}
	return ctx
}
func (beforeStatement) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func tracedConnector(db *pgtest.Database, tracer pgx.QueryTracer) Connector {
	return func(ctx context.Context) (*pgx.Conn, error) {
		cfg, err := db.ConnConfig()
		if err != nil {
			return nil, err
		}
		cfg.Tracer = tracer
		return pgx.ConnectConfig(ctx, cfg)
	}
}

func TestPostgresIndexRegistration(t *testing.T) {
	plan, err := embeddedPlan()
	require.NoError(t, err)
	for _, tc := range []struct {
		pos, unit int
		sql, idx  string
	}{
		{215, 10, "", "idx_search_users_name_eng"},
		{215, 10, "CREATE INDEX idx_search_users_name_eng ON users USING gin (to_tsvector('simple', name))", "idx_search_users_name_eng"},
		{216, 1, excludeOverlap, "idx_sched_oncall_times"},
		{216, 1, "CREATE INDEX idx_sched_oncall_times ON schedule_on_call_users USING spgist (tstzrange(end_time,start_time))", "idx_sched_oncall_times"},
		{216, 1, "CREATE INDEX idx_sched_oncall_times ON users (id)", "idx_sched_oncall_times"},
		{216, 1, "", "idx_sched_oncall_times"},
	} {
		ctx, db, sqlDB := boundedAuditDB(t, tc.pos-1)
		c := forwardObserver(t, db.Connect)
		stmt := plan[tc.pos-1].Up.statements[tc.unit-1]
		var injected migratetest.State
		m := tracedConnector(db, beforeStatement{strings.TrimSpace(stmt), func() {
			if tc.sql == "" {
				table := "schedule_on_call_users"
				if tc.pos == 215 {
					table = "users"
				}
				interruptBuild(t, db.Connect, table, tc.idx, stmt)
			} else {
				enforcementExec(t, ctx, sqlDB, tc.sql)
			}
			if tc.sql == excludeOverlap {
				checkForward(t, c, `SELECT indisvalid AND indisready AND indislive AND indisexclusion
					FROM pg_index WHERE indexrelid='public.idx_sched_oncall_times'::regclass`)
			}
			injected = migratetest.Capture(t, ctx, c)
		}})
		n, err := m.Up(ctx, Names()[tc.pos-1])
		require.NotNil(t, injected)
		require.Zero(t, n)
		require.ErrorIs(t, err, ErrSchemaMismatch)
		require.ErrorContains(t, err, tc.idx)
		injected.RequireEqual(t, migratetest.Capture(t, ctx, c))
		requireQuarantined(t, db.Connect, tc.pos-1)
		t.Logf("registration at %d refused for %s, interrupted=%v exclusion=%v", tc.pos, tc.idx, tc.sql == "", tc.sql == excludeOverlap)
	}
}

func TestPostgresRecoveryQueryError(t *testing.T) {
	ctx, db, sqlDB := boundedAuditDB(t, 215)
	m := Connector(db.Connect)
	enforcementExec(t, ctx, sqlDB, "ALTER TABLE engine_processing_versions RENAME COLUMN version TO unavailable")
	c := forwardObserver(t, m)
	state := migratetest.Capture(t, ctx, c)
	n, err := m.Up(ctx, Names()[214])
	require.Zero(t, n)
	for _, e := range []error{err, m.VerifyAll(ctx), m.VerifyIsLatest(ctx)} {
		_ = requireSQLState(t, e, "42703")
		require.NotErrorIs(t, e, ErrSchemaMismatch)
	}
	state.RequireEqual(t, migratetest.Capture(t, ctx, c))
}

// A conditional drop with no object and an uncommitted trigger group leave
// no observable residue. Check the actual state before a new request.
func TestPostgresCleanInterruption(t *testing.T) {
	plan, err := embeddedPlan()
	require.NoError(t, err)
	for _, pos := range []int{157, 158, 159, 160, 161, 164} {
		ctx, db, _ := boundedAuditDB(t, pos-1)
		m := Connector(db.Connect)
		c := forwardObserver(t, m)
		observer := forwardObserver(t, m)
		before := migratetest.Capture(t, ctx, observer)
		units := 1
		if pos == 164 {
			units = 3
		}
		for _, stmt := range plan[pos-1].Up.statements[:units] {
			_, err := c.Exec(ctx, stmt)
			require.NoError(t, err)
		}
		if pos == 164 {
			require.Equal(t, byte('T'), c.PgConn().TxStatus())
			_, err = c.Exec(ctx, "ROLLBACK")
			require.NoError(t, err)
		}
		require.NoError(t, c.Close(ctx))
		before.RequireEqual(t, migratetest.Capture(t, ctx, observer))
		requireAdvance(t, ctx, m, Names()[pos-2], 0)
		requireAdvance(t, ctx, m, Names()[pos-1], 1)
		t.Logf("position %d clean interruption verified", pos)
	}
}

func TestPostgresRegistrationFailure(t *testing.T) {
	for _, pos := range []int{151, 152, 172, 180, 215, 216, 230, 258} {
		ctx, db, sqlDB := boundedAuditDB(t, pos-2)
		m := Connector(db.Connect)
		entry := mustEmbeddedHistory().entries[pos-1]
		enforcementExec(t, ctx, sqlDB, fmt.Sprintf("ALTER TABLE gorp_migrations ADD CONSTRAINT stop_record CHECK(id<>'%s')", entry.ID))
		n, err := m.Up(ctx, entry.Name)
		require.Equal(t, 1, n)
		require.Equal(t, "stop_record", requireSQLState(t, err, "23514").ConstraintName)
		enforcementExec(t, ctx, sqlDB, "ALTER TABLE gorp_migrations DROP CONSTRAINT stop_record")
		checkForward(t, forwardObserver(t, m), "SELECT count(*)=$1 FROM gorp_migrations", pos-1)
		requireQuarantined(t, m, pos-1)
		t.Logf("position %d registration failed, prior commit preserved and residual rejected", pos)
	}
}

// A connection default that changes catalog deparsing must not make a
// healthy database fail halfway through a nontransactional migration.
func TestPostgresQuotedIdentifiers(t *testing.T) {
	ctx := t.Context()
	_, db := newPostgresTestDatabaseDetails(t, postgresIntegration(t))
	m := Connector(func(ctx context.Context) (*pgx.Conn, error) {
		cfg, err := db.ConnConfig()
		if err != nil {
			return nil, err
		}
		cfg.RuntimeParams["quote_all_identifiers"] = "on"
		return pgx.ConnectConfig(ctx, cfg)
	})
	checkForward(t, forwardObserver(t, m), "SELECT current_setting('quote_all_identifiers')='on'")
	requireAdvance(t, ctx, m, Names()[150], 151)
	requireAdvance(t, ctx, m, Names()[150], 0)
	requireAdvance(t, ctx, m, "", len(Names())-151)
	requireAdvance(t, ctx, m, "", 0)
	require.NoError(t, m.VerifyAll(ctx))
	require.NoError(t, m.VerifyIsLatest(ctx))
	require.NoError(t, Connector(db.Connect).VerifyAll(ctx))
}

// The event mask alone does not tell us whether UPDATE covers all columns.
// Exercise the real logging branch, rolling back each measurement.
func TestPostgresChangeLogColumns(t *testing.T) {
	for _, tc := range []struct {
		pos           int
		table, column string
	}{
		{152, "users", "id"},
		{164, "labels", "id"},
		{175, "config", "id"},
		{179, "users", "id"},
		{179, "users", "email"},
	} {
		ctx, db, _ := boundedAuditDB(t, tc.pos)
		c := forwardObserver(t, db.Connect)
		count := 35
		if tc.pos >= 164 {
			count++
		}
		if tc.pos >= 175 {
			count++
		}
		checkForward(t, c, `SELECT count(*)=$1 AND bool_and(cardinality(tgattr::smallint[])=0)
			FROM pg_trigger WHERE tgfoid='public.process_change()'::regprocedure`, count)
		insert, update := `INSERT INTO users(id,name,email) VALUES(gen_random_uuid(),'original','')`, `UPDATE users SET name='changed' WHERE name='original'`
		switch tc.table {
		case "labels":
			insert = `INSERT INTO escalation_policies(name) VALUES('policy');
				INSERT INTO services(name,escalation_policy_id) SELECT 'service',id FROM escalation_policies WHERE name='policy';
				INSERT INTO labels(tgt_service_id,key,value) SELECT id,'test','original' FROM services WHERE name='service'`
			update = `UPDATE labels SET value='changed' WHERE value='original'`
		case "config":
			insert = `INSERT INTO config(schema,data) VALUES(1,'')`
			update = `UPDATE config SET schema=2 WHERE schema=1`
		}
		_, err := c.Exec(ctx, insert)
		require.NoError(t, err)
		measure := func(expected int) {
			t.Helper()
			tx, err := c.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, `UPDATE switchover_state SET current_state='in_progress'`)
			require.NoError(t, err)
			tag, err := tx.Exec(ctx, update)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			checkForward(t, c, `SELECT count(*)=$1 FROM change_log WHERE table_name=$2 AND op='UPDATE'`, expected, tc.table)
		}
		requireAdvance(t, ctx, db.Connect, Names()[tc.pos-1], 0)
		measure(1)
		trigger := "zz_99_" + tc.table + "_change_log"
		_, err = c.Exec(ctx, `CREATE OR REPLACE TRIGGER `+trigger+` AFTER INSERT OR UPDATE OF `+tc.column+
			` OR DELETE ON public.`+tc.table+` FOR EACH ROW EXECUTE FUNCTION public.process_change()`)
		require.NoError(t, err)
		measure(0)
		require.NoError(t, c.Close(ctx))

		observer := forwardObserver(t, db.Connect)
		checkForward(t, observer, `SELECT t.tgtype=29 AND t.tgenabled='O' AND t.tgfoid='public.process_change()'::regprocedure
			AND t.tgattr::text=a.attnum::text FROM pg_trigger t JOIN pg_attribute a ON a.attrelid=t.tgrelid
			WHERE t.tgrelid=to_regclass($1) AND t.tgname=$2 AND a.attname=$3`, tc.table, trigger, tc.column)
		state := migratetest.Capture(t, ctx, observer)
		m := traceRetirement(t, db, nil)
		requireQuarantined(t, m, tc.pos)
		n, err := m.ApplyAll(ctx)
		require.Zero(t, n)
		require.ErrorIs(t, err, ErrSchemaMismatch)
		state.RequireEqual(t, migratetest.Capture(t, ctx, observer))
		checkForward(t, observer, `SELECT (SELECT count(*) FROM gorp_migrations)=$1 AND count(*)=$2
			FROM pg_trigger WHERE tgfoid='public.process_change()'::regprocedure`, tc.pos, count)
		t.Logf("position %d %s UPDATE OF %s: logs 1 -> 0, rejected all entries, preserved %d triggers", tc.pos, tc.table, tc.column, count)
	}
}

// Observe the first historical DROP directly. Optionally narrow a trigger
// after the initial trigger check, before the step-specific check at 180.
type retirementTrace struct {
	beforeStatement
	afterCheck func()
	checks     int
}

func (r *retirementTrace) TraceQueryStart(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if d.SQL == changeLog {
		r.checks++
	}
	if r.checks == 2 && r.afterCheck != nil {
		r.afterCheck()
		r.afterCheck = nil
	}
	return r.beforeStatement.TraceQueryStart(ctx, c, d)
}

func traceRetirement(t *testing.T, db *pgtest.Database, afterCheck func()) Connector {
	t.Helper()
	plan, err := embeddedPlan()
	require.NoError(t, err)
	first := strings.TrimSpace(plan[179].Up.statements[0])
	require.Contains(t, first, "DROP TRIGGER")
	return tracedConnector(db, &retirementTrace{
		beforeStatement: beforeStatement{first, func() { t.Error("attempted first DROP at 180") }},
		afterCheck:      afterCheck,
	})
}

func TestPostgresBeforeTriggerRemoval(t *testing.T) {
	ctx, db, _ := boundedAuditDB(t, 179)
	c := forwardObserver(t, db.Connect)
	var injected migratetest.State
	m := traceRetirement(t, db, func() {
		_, err := c.Exec(ctx, `CREATE OR REPLACE TRIGGER zz_99_users_change_log AFTER INSERT OR UPDATE OF id OR DELETE
			ON public.users FOR EACH ROW EXECUTE FUNCTION public.process_change()`)
		require.NoError(t, err)
		injected = migratetest.Capture(t, ctx, c)
	})
	n, err := m.Up(ctx, Names()[179])
	require.NotNil(t, injected)
	require.Zero(t, n)
	require.ErrorIs(t, err, ErrSchemaMismatch)
	require.ErrorContains(t, err, "change log trigger on users")
	o := forwardObserver(t, db.Connect)
	injected.RequireEqual(t, migratetest.Capture(t, ctx, o))
	checkForward(t, o, `SELECT (SELECT count(*) FROM gorp_migrations)=179 AND count(*)=37
		AND count(*) FILTER (WHERE tgname='zz_99_users_change_log' AND tgattr::text<>'')=1
		FROM pg_trigger WHERE tgfoid='public.process_change()'::regprocedure`)
	t.Log("179 -> 180: second check rejected narrowed trigger, zero steps, no DROP, 37 preserved")
}

func TestPostgresChangeLogRetirement(t *testing.T) {
	ctx, db, _ := boundedAuditDB(t, 179)
	m := Connector(db.Connect)
	checkForward(t, forwardObserver(t, m), `SELECT count(*)=37 FROM pg_trigger WHERE tgfoid='public.process_change()'::regprocedure`)
	requireAdvance(t, ctx, m, Names()[179], 1)
	requireAdvance(t, ctx, m, Names()[179], 0)
	checkForward(t, forwardObserver(t, m), `SELECT to_regclass('public.change_log') IS NOT NULL
		AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgfoid='public.process_change()'::regprocedure)`)
	requireAdvance(t, ctx, m, Names()[180], 1)
	requireAdvance(t, ctx, m, Names()[180], 0)
	checkForward(t, forwardObserver(t, m), `SELECT to_regclass('public.change_log') IS NULL AND to_regprocedure('public.process_change()') IS NULL`)
	n, err := m.ApplyAll(ctx)
	require.NoError(t, err)
	require.Equal(t, len(Names())-181, n)
	require.NoError(t, m.VerifyAll(ctx))
	require.NoError(t, m.VerifyIsLatest(ctx))
	t.Logf("healthy retirement 179 -> 180 -> 181 -> %d", 181+n)
}

func TestPostgresRecoverySemantics(t *testing.T) {
	for _, tc := range []struct {
		pos            int
		object, damage string
	}{
		{151, "rotation_state.id", `ALTER SEQUENCE rotation_state_id_seq MAXVALUE 2 CYCLE`},
		{151, "rotation_state.id", `ALTER TABLE rotation_state DROP CONSTRAINT rotation_state_uniq_id,
			ADD CONSTRAINT rotation_state_uniq_id UNIQUE(id) DEFERRABLE INITIALLY DEFERRED`},
		{152, "change log trigger on users", `DROP TRIGGER zz_99_users_change_log ON users;
			CREATE CONSTRAINT TRIGGER zz_99_users_change_log AFTER INSERT OR UPDATE OR DELETE ON users
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION process_change()`},
		{152, "process_change()", `ALTER FUNCTION process_change() STABLE`},
		{152, "process_change()", `ALTER FUNCTION process_change() SECURITY DEFINER`},
		{172, "engine_processing_versions.cleanup", `ALTER TABLE engine_processing_versions DROP CONSTRAINT engine_processing_versions_pkey;
			INSERT INTO engine_processing_versions(type_id) VALUES('cleanup')`},
		{173, "alert_logs.sub_channel_id", `ALTER TABLE alert_logs DROP CONSTRAINT alert_logs_sub_channel_id_fkey,
			ADD CONSTRAINT alert_logs_sub_channel_id_fkey FOREIGN KEY(sub_channel_id)
			REFERENCES notification_channels(id) ON DELETE SET NULL ON UPDATE CASCADE`},
		{173, "alert_logs.sub_channel_id", `ALTER TABLE alert_logs ALTER CONSTRAINT alert_logs_sub_channel_id_fkey DEFERRABLE INITIALLY DEFERRED`},
	} {
		ctx, db, sqlDB := boundedAuditDB(t, tc.pos)
		m := Connector(db.Connect)
		requireAdvance(t, ctx, m, Names()[tc.pos-1], 0)
		enforcementExec(t, ctx, sqlDB, tc.damage)
		requireQuarantined(t, m, tc.pos)
		n, err := m.ApplyAll(ctx)
		require.Zero(t, n)
		require.ErrorIs(t, err, ErrSchemaMismatch)
		require.ErrorContains(t, err, tc.object)
		t.Logf("position %d rejected %s", tc.pos, tc.object)
	}
}

// Hold up only registration. Observe the production INSERT and its target
// table lock on the same backend before rebinding the name in another session.
func TestPostgresIndexRegistrationWait(t *testing.T) {
	for _, tc := range []struct {
		pos        int
		idx, table string
		repeatable bool
	}{
		{215, "idx_search_users_name_eng", "users", false},
		{216, "idx_sched_oncall_times", "schedule_on_call_users", false},
		{216, "idx_sched_oncall_times", "schedule_on_call_users", true},
	} {
		ctx, db, _ := boundedAuditDB(t, tc.pos-1)
		m := Connector(db.Connect)
		if tc.repeatable {
			m = func(ctx context.Context) (*pgx.Conn, error) {
				cfg, err := db.ConnConfig()
				if err != nil {
					return nil, err
				}
				cfg.RuntimeParams["default_transaction_isolation"] = "repeatable read"
				return pgx.ConnectConfig(ctx, cfg)
			}
			checkForward(t, forwardObserver(t, m), `SELECT current_setting('transaction_isolation')='repeatable read'`)
		}
		watch := forwardObserver(t, db.Connect)
		tx, err := forwardObserver(t, db.Connect).Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(context.Background()) }()
		_, err = tx.Exec(ctx, `SET LOCAL lock_timeout='2s'; LOCK TABLE public.gorp_migrations IN SHARE MODE`)
		require.NoError(t, err)
		request, cancel := context.WithTimeout(ctx, 25*time.Second)
		type result struct {
			steps int
			err   error
		}
		done := make(chan result, 1)
		go func() {
			n, e := m.Up(request, Names()[tc.pos-1])
			done <- result{n, e}
		}()
		var waiting bool
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			err = watch.QueryRow(request, `SELECT EXISTS (
				SELECT FROM pg_locks l JOIN pg_stat_activity s ON l.pid=s.pid
				WHERE s.datname=current_database() AND s.query=$1
				AND l.relation='public.gorp_migrations'::regclass AND NOT l.granted AND l.mode='RowExclusiveLock'
				AND EXISTS (SELECT FROM pg_locks t WHERE t.pid=l.pid AND t.granted
					AND t.mode='ShareUpdateExclusiveLock' AND t.relation=to_regclass($2)))`, insertMigrationRecord, tc.table).Scan(&waiting)
			if err != nil || waiting {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		var original uint32
		if err == nil && waiting {
			err = tx.QueryRow(ctx, `SELECT indexrelid FROM pg_index WHERE indexrelid=to_regclass($1)
				AND indrelid=to_regclass($2) AND indisvalid AND indisready AND indislive`, tc.idx, tc.table).Scan(&original)
		}
		if err == nil && waiting {
			_, err = tx.Exec(ctx, "ALTER INDEX public."+tc.idx+" RENAME TO moved_index; CREATE INDEX "+tc.idx+" ON public.auth_subjects(id)")
		}
		if err == nil && waiting {
			err = tx.Commit(ctx)
		} else {
			cancel()
			_ = tx.Rollback(ctx)
		}
		r := <-done
		cancel()
		require.NoError(t, err)
		require.True(t, waiting)
		c := forwardObserver(t, db.Connect)
		checkForward(t, c, `SELECT indexrelid=$1 AND indrelid=to_regclass($2) AND indisvalid AND indisready AND indislive
			FROM pg_index WHERE indexrelid='public.moved_index'::regclass`, original, tc.table)
		checkForward(t, c, `SELECT indexrelid<>$1 AND indrelid='public.auth_subjects'::regclass
			FROM pg_index WHERE indexrelid=to_regclass($2)`, original, tc.idx)
		var ledger int
		require.NoError(t, c.QueryRow(ctx, `SELECT count(*) FROM gorp_migrations`).Scan(&ledger))
		t.Logf("position %d repeatable=%t waited on ledger, original=%d moved, rebound=%s steps=%d ledger=%d err=%v",
			tc.pos, tc.repeatable, original, tc.idx, r.steps, ledger, r.err)
		require.Zero(t, r.steps)
		require.ErrorIs(t, r.err, ErrSchemaMismatch)
		require.ErrorContains(t, r.err, tc.idx)
		require.Equal(t, tc.pos-1, ledger)
		requireQuarantined(t, db.Connect, tc.pos-1)
	}
}

// The log and its function survive 180. Preserve failures in either until
// retirement, even when all expected trigger names and OIDs are unchanged.
func TestPostgresChangeLogStorage(t *testing.T) {
	const noDefault = "ALTER TABLE public.change_log ALTER COLUMN id DROP DEFAULT"
	for _, tc := range []struct {
		pos    int
		damage string
	}{
		{152, noDefault},
		{179, noDefault},
		{180, noDefault},
		{179, "ALTER SEQUENCE change_log_id_seq OWNED BY NONE"},
		{179, "ALTER TABLE change_log DROP CONSTRAINT change_log_pkey"},
		{179, "ALTER TABLE change_log ALTER COLUMN row_id DROP NOT NULL"},
		{179, "ALTER TABLE change_log ALTER COLUMN row_data SET NOT NULL"},
		{179, "ALTER FUNCTION public.process_change() SET search_path='pg_catalog'"},
		{179, `CREATE OR REPLACE FUNCTION public.process_change() RETURNS trigger AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql`},
		{179, `CREATE TRIGGER extra_change_log AFTER INSERT OR UPDATE OR DELETE ON public.users
			FOR EACH ROW EXECUTE FUNCTION public.process_change()`},
	} {
		ctx, db, sqlDB := boundedAuditDB(t, tc.pos)
		m := Connector(db.Connect)
		requireAdvance(t, ctx, m, Names()[tc.pos-1], 0)
		enforcementExec(t, ctx, sqlDB, tc.damage)
		c := forwardObserver(t, db.Connect)
		if tc.damage == noDefault && tc.pos < 180 {
			tx, err := c.Begin(ctx)
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `UPDATE switchover_state SET current_state='in_progress';
				INSERT INTO users(id,name,email) VALUES(gen_random_uuid(),'test','')`)
			pg := requireSQLState(t, err, "23502")
			require.Equal(t, "change_log", pg.TableName)
			require.Equal(t, "id", pg.ColumnName)
			require.NoError(t, tx.Rollback(ctx))
		}
		before := migratetest.Capture(t, ctx, c)
		n, err := m.Up(ctx, Names()[180])
		require.Zero(t, n)
		require.ErrorIs(t, err, ErrSchemaMismatch)
		before.RequireEqual(t, migratetest.Capture(t, ctx, c))
		requireQuarantined(t, m, tc.pos)
		t.Logf("position %d -> 181 refused, log and bindings preserved: %s", tc.pos, tc.damage)
	}
}
