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
