package migrate

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth/sessionaudit"
	"github.com/target/goalert/engine/processinglock"
	"github.com/target/goalert/lock"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/test/smoke/migratetest"
	audit "github.com/target/goalert/user/authsubjectdeleteaudit"
)

func forwardObserver(t *testing.T, m Connector) *pgx.Conn {
	t.Helper()
	c, err := m(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close(context.Background())) })
	return c
}

func checkForward(t *testing.T, c *pgx.Conn, query string, args ...any) {
	t.Helper()
	var ok bool
	require.NoError(t, c.QueryRow(t.Context(), query, args...).Scan(&ok))
	require.True(t, ok, query)
}

func requireBlocked(t *testing.T, m Connector, reason error, targets ...string) {
	t.Helper()
	ctx := t.Context()
	c := forwardObserver(t, m)
	state := migratetest.Capture(t, ctx, c)
	for _, name := range targets {
		n, err := m.Up(ctx, name)
		require.Zero(t, n)
		require.ErrorIs(t, err, reason)
		state.RequireEqual(t, migratetest.Capture(t, ctx, c))
	}
	for _, verify := range []func(context.Context) error{m.VerifyAll, m.VerifyIsLatest} {
		require.ErrorIs(t, verify(ctx), reason)
		state.RequireEqual(t, migratetest.Capture(t, ctx, c))
	}
}

func TestPostgresForwardAuditBoundaries(t *testing.T) {
	for _, stop := range []int{302, 303, 304} {
		ctx, db, sqlDB := boundedAuditDB(t, 302)
		m := Connector(db.Connect)
		c := forwardObserver(t, m)
		names := Names()
		requireAdvance(t, ctx, m, names[302], 1)
		e := asSchemaEvent(1<<53 + 1)
		tx, err := sqlDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		require.NoError(t, audit.Append(ctx, tx, e))
		require.NoError(t, tx.Commit())
		owner, retained, revoked := uuid.New(), uuid.New(), uuid.New()
		enforcementExec(t, ctx, sqlDB, "INSERT INTO users(id,name,email) VALUES($1,'history','')", owner)
		enforcementExec(t, ctx, sqlDB, "INSERT INTO auth_user_sessions(id,user_agent,user_id) VALUES($1,'synthetic',$2),($3,'synthetic',$2)", retained, owner, revoked)
		checkForward(t, c, "SELECT root_id=9007199254740993 AND before_context->>'id'='9007199254740993' FROM auth_subject_delete_audit_events WHERE event_id=$1", e.EventID)
		requireLowerTarget(t, ctx, m, names[301])
		requireAdvance(t, ctx, m, names[302], 0)
		requireAdvance(t, ctx, m, names[303], 1)
		var sessionAuditID uuid.UUID
		require.NoError(t, c.QueryRow(ctx, "SELECT audit_resource_id FROM auth_user_sessions WHERE id=$1", revoked).Scan(&sessionAuditID))
		event := sessionMigrationEvent()
		revokeTx, err := sqlDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = revokeTx.Rollback() }()
		receipt, err := sessionaudit.RevokeSelected(permission.SystemContext(ctx, "Test"), revokeTx, event, revoked.String())
		require.NoError(t, err)
		require.NoError(t, receipt.Append(ctx, revokeTx, event))
		require.NoError(t, revokeTx.Commit())
		checkForward(t, c, `SELECT EXISTS(SELECT FROM auth_user_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND u.id=$2)
            AND NOT EXISTS(SELECT FROM auth_user_sessions WHERE id=$3)
            AND EXISTS(SELECT FROM user_session_revoke_audit_events h JOIN user_session_revoke_audit_details d USING(event_id)
                WHERE h.event_id=$4 AND d.session_audit_id=$5 AND d.target_user_id=$2 AND h.affected_count=1)`, retained, owner, revoked, event.EventID, sessionAuditID)
		for _, target := range []int{303, 302, 301, 1} {
			requireLowerTarget(t, ctx, m, names[target-1])
		}
		requireAdvance(t, ctx, m, names[303], 0)
		t.Log("303 and 304 nonempty audit, session, relationship and ledger checks passed")
		if stop == 304 {
			requireAdvance(t, ctx, m, names[304], 1)
			requireLowerTarget(t, ctx, m, names[301])
			requireAdvance(t, ctx, m, "", len(names)-305)
			requireLowerTarget(t, ctx, m, names[301])
			require.NoError(t, m.VerifyAll(ctx))
			continue
		}
		// Synthetic private corruption only. Model the two ledgers left by
		// old binaries without executing any historical reverse SQL.
		for pos := 304; pos > stop; pos-- {
			enforcementExec(t, ctx, sqlDB, "DELETE FROM ms_oncall_migration_provenance WHERE canonical_position=$1", pos)
			enforcementExec(t, ctx, sqlDB, "DELETE FROM gorp_migrations WHERE id=$1", mustEmbeddedHistory().entries[pos-1].ID)
		}
		checkForward(t, c, "SELECT count(*)=$1 AND (SELECT count(*)=$1 FROM ms_oncall_migration_provenance) FROM gorp_migrations", stop)
		requireBlocked(t, m, ErrSchemaMismatch, names[300], names[stop-1], names[303], "")
		t.Logf("rejected synthetic ledger prefix %d with retained audit objects", stop)
	}
}

func TestPostgresForwardUsers(t *testing.T) {
	ctx := t.Context()
	admission := postgresIntegration(t)
	for _, populated := range []bool{false, true} {
		db := newPostgresTestDatabase(t, admission)
		m := Connector(db.Connect)
		c := forwardObserver(t, m)
		empty := migratetest.Capture(t, ctx, c)
		n, err := m.Up(ctx, "unknown")
		require.ErrorIs(t, err, ErrUnknownTarget)
		require.Zero(t, n)
		empty.RequireEqual(t, migratetest.Capture(t, ctx, c))
		requireAdvance(t, ctx, m, "init", 1)
		checkForward(t, c, "SELECT data_type='text' AND column_default IS NULL FROM information_schema.columns WHERE table_name='goalert_user' AND column_name='role'")
		id := uuid.New()
		if populated {
			_, err := c.Exec(ctx, `INSERT INTO goalert_user(id,email,first_name,last_name,login,role,email_verified,bio)
                VALUES($1,'u@example.invalid','First','Last','user1','admin',true,'bio'),(gen_random_uuid(),'v@example.invalid',NULL,'Only','user2',NULL,false,NULL)`, id)
			require.NoError(t, err)
			_, err = c.Exec(ctx, `INSERT INTO contact(id,name,type,value,user_id) VALUES(gen_random_uuid()::text,'fixture','EMAIL','fixture@example.invalid',$1)`, id)
			require.NoError(t, err)
			_, err = c.Exec(ctx, `INSERT INTO notification_rule(id,delay,user_id,contact_id) SELECT gen_random_uuid()::text,5,user_id,id FROM contact`)
			require.NoError(t, err)
		}
		if populated {
			// The first statement renames the table. Casting an invalid legacy
			// role later in the same step must restore the complete old state.
			_, err := c.Exec(ctx, "UPDATE goalert_user SET role='bad-role' WHERE id=$1", id)
			require.NoError(t, err)
			before := migratetest.Capture(t, ctx, c)
			n, err := m.Up(ctx, "users-table")
			require.Zero(t, n)
			_ = requireSQLState(t, err, "22P02")
			before.RequireEqual(t, migratetest.Capture(t, ctx, c))
			_, err = c.Exec(ctx, "UPDATE goalert_user SET role='admin' WHERE id=$1", id)
			require.NoError(t, err)
			requireAdvance(t, ctx, m, "init", 0)
		}
		requireAdvance(t, ctx, m, "users-table", 1)
		requireLowerTarget(t, ctx, m, "init")
		requireAdvance(t, ctx, m, "users-table", 0)
		checkForward(t, c, `SELECT udt_name='enum_user_role' AND column_default='''unknown''::enum_user_role' AND is_nullable='NO'
            FROM information_schema.columns WHERE table_name='users' AND column_name='role'`)
		checkForward(t, c, `SELECT NOT EXISTS(SELECT FROM information_schema.columns WHERE table_name='users' AND column_name IN ('login','first_name','last_name','time_zone','title','schedule_color'))`)
		requireAdvance(t, ctx, m, "user-settings", 1)
		if populated {
			checkForward(t, c, `SELECT EXISTS(SELECT FROM users WHERE id=$1 AND name='First Last' AND role='admin' AND email_verified AND bio='bio' AND email='u@example.invalid')
                AND EXISTS(SELECT FROM users WHERE name='Only' AND role='user' AND bio='')
                AND EXISTS(SELECT FROM user_notification_rules r JOIN user_contact_methods cm ON cm.id=r.contact_method_id WHERE r.user_id=$1 AND cm.user_id=$1 AND r.delay=5 AND cm.type='EMAIL')`, id)
		}
		requireLowerTarget(t, ctx, m, "init")
		requireAdvance(t, ctx, m, "user-settings", 0)
		requireAdvance(t, ctx, m, "", len(Names())-3)
		require.NoError(t, m.VerifyAll(ctx))
	}
	ctx, db, sqlDB := boundedAuditDB(t, 1)
	// Model the legacy 2 -> 1 residual text default only.
	enforcementExec(t, ctx, sqlDB, "ALTER TABLE goalert_user ALTER COLUMN role SET DEFAULT 'user'::text")
	requireBlocked(t, db.Connect, ErrSchemaMismatch, "init", "users-table", "")
}

func TestPostgresForwardFailureBoundaries(t *testing.T) {
	for _, pos := range []int{3, 67} {
		ctx, db, sqlDB := boundedAuditDB(t, pos-2)
		m := Connector(db.Connect)
		target := mustEmbeddedHistory().entries[pos-1]
		enforcementExec(t, ctx, sqlDB, fmt.Sprintf("ALTER TABLE gorp_migrations ADD CONSTRAINT stop_record CHECK(id<>'%s')", target.ID))
		n, err := m.Up(ctx, target.Name)
		require.Equal(t, 1, n)
		require.Equal(t, "stop_record", requireSQLState(t, err, "23514").ConstraintName)
		c := forwardObserver(t, m)
		checkForward(t, c, "SELECT count(*)=$1 FROM gorp_migrations", pos-1)
		enforcementExec(t, ctx, sqlDB, "ALTER TABLE gorp_migrations DROP CONSTRAINT stop_record")
		if pos == 3 {
			checkForward(t, c, "SELECT to_regclass('user_contact_methods') IS NULL AND to_regclass('contact') IS NOT NULL AND to_regclass('users') IS NOT NULL")
			requireAdvance(t, ctx, m, target.Name, 1)
		} else {
			checkForward(t, c, "SELECT count(*)=4 FROM pg_enum WHERE enumtypid='enum_alert_log_event'::regtype AND enumlabel IN ('acknowledged','policy_updated','duplicate_suppressed','escalation_request')")
			requireBlocked(t, m, ErrSchemaMismatch, Names()[65], target.Name, "")
		}
	}
}

// Sequence increments survive rollback. The trigger advances the sequence only
// after it observes both the step's DDL and its execution record in the same
// transaction. A check violation on the provenance row then aborts the step.
func TestPostgresForwardLateFailures(t *testing.T) {
	for _, step := range []struct {
		pos      int
		observed string
	}{
		{276, "EXISTS(SELECT FROM organizations WHERE canonical_name='ms-oncall.default')"},
		{291, "to_regclass('schedule_rotation_update_audit_events') IS NOT NULL"},
		{304, "to_regclass('user_session_revoke_audit_events') IS NOT NULL"},
		{322, "pg_get_functiondef('public.fn_enforce_status_update_same_user()'::regprocedure) LIKE '%FROM public.user_contact_methods%'"},
		{323, "NOT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relname LIKE 'switchover%') AND NOT EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace AND typname LIKE '%switchover%')"},
	} {
		pos := step.pos
		ctx, db, sqlDB := boundedAuditDB(t, pos-1)
		m := Connector(db.Connect)
		before := migratetest.Capture(t, ctx, forwardObserver(t, m))
		enforcementExec(t, ctx, sqlDB, fmt.Sprintf(`
            CREATE SEQUENCE observed;
            CREATE FUNCTION observe_step() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.canonical_position=%d AND EXISTS(SELECT FROM gorp_migrations WHERE id=NEW.migration_id)
                   AND (%s) THEN PERFORM nextval('observed'); END IF;
                RETURN NEW;
            END; $$;
            CREATE TRIGGER observe_step BEFORE INSERT ON ms_oncall_migration_provenance FOR EACH ROW EXECUTE FUNCTION observe_step();
            ALTER TABLE ms_oncall_migration_provenance ADD CONSTRAINT stop_provenance CHECK(canonical_position<>%d)`, pos, step.observed, pos))
		n, err := m.Up(ctx, Names()[pos-1])
		require.Zero(t, n)
		require.Equal(t, "stop_provenance", requireSQLState(t, err, "23514").ConstraintName)
		c := forwardObserver(t, m)
		checkForward(t, c, "SELECT is_called AND last_value=1 FROM observed")
		enforcementExec(t, ctx, sqlDB, `DROP TRIGGER observe_step ON ms_oncall_migration_provenance; DROP FUNCTION observe_step(); DROP SEQUENCE observed; ALTER TABLE ms_oncall_migration_provenance DROP CONSTRAINT stop_provenance`)
		before.RequireEqual(t, migratetest.Capture(t, ctx, c))
		requireAdvance(t, ctx, m, Names()[pos-2], 0)
		requireAdvance(t, ctx, m, Names()[pos-1], 1)
		t.Logf("position %d reached provenance after DDL and gorp, rolled back, resumed one step", pos)
	}
}

func TestPostgresForwardLocking(t *testing.T) {
	ctx, db, sqlDB := boundedAuditDB(t, 321)
	m := Connector(db.Connect)
	c := forwardObserver(t, m)
	var cfg processinglock.Config
	require.NoError(t, sqlDB.QueryRowContext(ctx, "SELECT type_id,version FROM engine_processing_versions LIMIT 1").Scan(&cfg.Type, &cfg.Version))
	engine, err := processinglock.NewLock(ctx, sqlDB, cfg)
	require.NoError(t, err)
	tx, err := engine.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	cancelled, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	n, err := m.Up(cancelled, "")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Zero(t, n)
	checkForward(t, c, "SELECT count(*)=321 FROM gorp_migrations")
	require.NoError(t, tx.Rollback())
	require.NoError(t, acquireLock(ctx, c))
	_, err = engine.BeginTx(ctx, nil)
	require.ErrorIs(t, err, processinglock.ErrNoLock)
	type result struct {
		n   int
		err error
	}
	ch := make(chan result, 2)
	for range 2 {
		go func() { n, e := m.Up(ctx, ""); ch <- result{n, e} }()
	}
	require.Eventually(t, func() bool {
		var waiting int
		err := c.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND query LIKE '%pg_try_advisory_lock%'`).Scan(&waiting)
		return err == nil && waiting == 2
	}, 5*time.Second, 20*time.Millisecond)
	checkForward(t, c, "SELECT pg_advisory_unlock($1)", lock.GlobalMigrate)
	var steps []int
	for range 2 {
		r := <-ch
		require.NoError(t, r.err)
		steps = append(steps, r.n)
	}
	slices.Sort(steps)
	require.Equal(t, []int{0, 2}, steps)
	// Close sends Terminate without waiting for PostgreSQL to release
	// the session lock. Observe that specific backend exiting before
	// checking that the engine can take the lock on its first attempt.
	var pid uint32
	verify := Connector(func(ctx context.Context) (*pgx.Conn, error) {
		conn, err := m(ctx)
		if err == nil {
			pid = conn.PgConn().PID()
		}
		return conn, err
	})
	require.NoError(t, verify.VerifyAll(ctx))
	require.NotZero(t, pid)
	require.Eventually(t, func() bool {
		var gone bool
		err := c.QueryRow(ctx, `SELECT NOT EXISTS (
			SELECT FROM pg_stat_activity WHERE datname = current_database() AND pid = $1
		)`, pid).Scan(&gone)
		return err == nil && gone
	}, 5*time.Second, 20*time.Millisecond)
	resumed, err := engine.BeginTx(ctx, nil)
	require.NoError(t, err)
	require.NoError(t, resumed.Rollback())
	t.Log("verification backend exited and first engine transaction succeeded")
}

func TestPostgresForwardComparisonControls(t *testing.T) {
	ctx, db, sqlDB := boundedAuditDB(t, 304)
	m := Connector(db.Connect)
	c := forwardObserver(t, m)
	enforcementExec(t, ctx, sqlDB, `CREATE TABLE typed_probe (v text,j jsonb,n numeric);
        INSERT INTO typed_probe VALUES (NULL,'{}',9007199254740993),('','{"x":null}',0),('null','[]',0),('d','[1,2]',1),('d','[1,2]',1)`)
	// Observe each shape using fresh sessions. Prepared SELECT * plans
	// from before an ALTER COLUMN cannot describe the new result type.
	capture := func() migratetest.State {
		conn, err := m(ctx)
		require.NoError(t, err)
		defer conn.Close(ctx)
		return migratetest.Capture(t, ctx, conn)
	}
	for _, change := range []string{
		"UPDATE typed_probe SET v='' WHERE v IS NULL", "UPDATE typed_probe SET v='null' WHERE v=''",
		"UPDATE typed_probe SET j='{}' WHERE j='{\"x\":null}'", "UPDATE typed_probe SET j='[]' WHERE j='{}'",
		"UPDATE typed_probe SET j='[2,1]' WHERE v='d'", "UPDATE typed_probe SET n=n-1 WHERE n>1",
		"UPDATE typed_probe SET v='x' WHERE ctid=(SELECT ctid FROM typed_probe WHERE v='d' LIMIT 1)",
		"ALTER TABLE typed_probe ALTER COLUMN v TYPE varchar(50)", "DROP TABLE typed_probe",
		"UPDATE ms_oncall_migration_provenance SET source_binding='{}' WHERE canonical_position=1",
		"UPDATE ms_oncall_migration_provenance SET content_sha256=repeat('0',64) WHERE canonical_position=1",
		"UPDATE ms_oncall_migration_provenance SET canonical_position=405 WHERE canonical_position=304",
		"UPDATE ms_oncall_migration_provenance SET recorded_at=recorded_at+interval '1 second' WHERE canonical_position=1",
	} {
		before := capture()
		before.RequireEqual(t, capture())
		tag, err := c.Exec(ctx, change)
		require.NoError(t, err)
		if tag.Update() {
			require.Positive(t, tag.RowsAffected())
		}
		after := capture()
		require.False(t, reflect.DeepEqual(before, after), change)
	}
}

// Only synthetic, isolated databases are used for contradictory histories.
func TestPostgresForwardAdmission(t *testing.T) {
	admission := postgresIntegration(t)
	ctx := t.Context()
	for _, tc := range []struct {
		inject string
		reason error
	}{
		{"CREATE TABLE orphan(v int)", ErrSchemaMismatch},
		{"CREATE TABLE ms_oncall_migration_provenance(v int)", ErrInvalidHistory},
		{"CREATE TABLE gorp_migrations(id text,applied_at timestamptz)", ErrSchemaMismatch},
		{"CREATE TABLE gorp_migrations(id text PRIMARY KEY,applied_at timestamptz); INSERT INTO gorp_migrations VALUES ('unknown',now())", ErrInvalidHistory},
		{"CREATE SCHEMA other; CREATE TABLE other.gorp_migrations(id text)", ErrSchemaMismatch},
	} {
		db := newPostgresTestDatabase(t, admission)
		m := Connector(db.Connect)
		c := forwardObserver(t, m)
		_, err := c.Exec(ctx, tc.inject)
		require.NoError(t, err)
		requireBlocked(t, m, tc.reason, "init", "", "init")
	}
	db := newPostgresTestDatabase(t, admission)
	m := Connector(db.Connect)
	c := forwardObserver(t, m)
	_, err := c.Exec(ctx, "CREATE SCHEMA other")
	require.NoError(t, err)
	for _, setup := range []string{"SET search_path TO other, public", "CREATE TEMP TABLE gorp_migrations(id text)", "SET search_path TO pg_catalog"} {
		shadow := Connector(func(ctx context.Context) (*pgx.Conn, error) {
			conn, err := m(ctx)
			if err != nil {
				return nil, err
			}
			if _, err = conn.Exec(ctx, setup); err != nil {
				_ = conn.Close(ctx)
				return nil, err
			}
			return conn, nil
		})
		requireBlocked(t, shadow, ErrSchemaMismatch, "init", "")
		checkForward(t, c, "SELECT to_regclass('public.gorp_migrations') IS NULL AND to_regclass('other.gorp_migrations') IS NULL")
	}
	require.NoError(t, ensureMigrationTable(ctx, c))
	requireAdvance(t, ctx, m, "init", 1)
	_, err = c.Exec(ctx, "DROP TABLE gorp_migrations")
	require.NoError(t, err)
	requireBlocked(t, m, ErrSchemaMismatch, "init", "")
	checkForward(t, c, "SELECT to_regclass('public.gorp_migrations') IS NULL AND to_regclass('public.goalert_user') IS NOT NULL")

	_, d, sqlDB := boundedAuditDB(t, 275)
	enforcementExec(t, ctx, sqlDB, "UPDATE ms_oncall_migration_provenance SET recorded_at='infinity' WHERE canonical_position=1")
	requireBlocked(t, d.Connect, ErrInvalidHistory, Names()[274], "")
	enforcementExec(t, ctx, sqlDB, "DROP TABLE gorp_migrations")
	requireBlocked(t, d.Connect, ErrInvalidHistory, Names()[274], "")
	checkForward(t, forwardObserver(t, d.Connect), "SELECT to_regclass('public.gorp_migrations') IS NULL")
}
