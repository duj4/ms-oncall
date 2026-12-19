package migrate

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestPostgresStatusContactUpgrade(t *testing.T) {
	ctx, database, db := boundedAuditDB(t, 321)
	m := Connector(database.Connect)
	f := newServiceProfileFixture(t, ctx, db)
	other := newBoundedFixture(t, ctx, db)
	cm := uuid.New()
	enforcementExec(t, ctx, db, `INSERT INTO user_contact_methods(id,user_id,name,dest,pending)
		VALUES($1,$2,'Status','{"Type":"builtin-smtp-email","Args":{"email_address":"status@example.invalid"}}',false)`, cm, f.actor)
	enforcementExec(t, ctx, db, `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, f.actor, cm)

	// Include trigger identity and function permissions, but allow the body and local path to change.
	snapshot := func() string {
		t.Helper()
		var state string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT jsonb_build_array(u,a,c,
			t.oid,pg_get_triggerdef(t.oid),t.tgenabled,p.oid,p.proowner,p.proacl,p.prosecdef,
			(SELECT md5(jsonb_agg(r ORDER BY canonical_position)::text)
			 FROM ms_oncall_migration_provenance r WHERE canonical_position<=321))::text
			FROM users u JOIN user_organization_assignments a ON a.user_id=u.id
			JOIN user_contact_methods c ON c.id=u.alert_status_log_contact_method_id AND c.user_id=u.id
			JOIN pg_trigger t ON t.tgrelid='public.users'::regclass AND t.tgname='trg_enforce_status_update_same_user'
			JOIN pg_proc p ON p.oid=t.tgfoid
			WHERE u.id=$1 AND c.id=$2 AND NOT p.prosecdef AND t.tgenabled='O'`, f.actor, cm).Scan(&state))
		return state
	}
	definition := func() string {
		t.Helper()
		var body string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT pg_get_functiondef(
			'public.fn_enforce_status_update_same_user()'::regprocedure)`).Scan(&body))
		return body
	}
	before, oldFunction := snapshot(), definition()
	const move = `UPDATE user_organization_assignments SET effective_organization_id=$2,
		effective_normal_organization_id=$2 WHERE user_id=$1`
	_, err := db.ExecContext(ctx, move, f.actor, other.org)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42P01", pgErr.Code)
	require.Contains(t, pgErr.Where, "fn_enforce_status_update_same_user")
	require.Contains(t, pgErr.Where, "notification_assignment_response_version")
	require.Equal(t, before, snapshot())

	// Force the last write to fail, after both the function replacement and gorp insert.
	enforcementExec(t, ctx, db, `ALTER TABLE ms_oncall_migration_provenance
		ADD CONSTRAINT test_stop_append CHECK (canonical_position <= 321)`)
	const target = "status-contact-ownership"
	n, err := m.Up(ctx, target)
	require.Equal(t, "test_stop_append", requireSQLState(t, err, "23514").ConstraintName)
	require.Zero(t, n)
	require.Equal(t, oldFunction, definition())
	require.Equal(t, before, snapshot())
	for _, table := range []string{"gorp_migrations", "ms_oncall_migration_provenance"} {
		require.EqualValues(t, 321, enforcementCount(t, ctx, db, "SELECT count(*) FROM "+table))
	}
	enforcementExec(t, ctx, db, `ALTER TABLE ms_oncall_migration_provenance DROP CONSTRAINT test_stop_append`)
	n, err = m.Up(ctx, target)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, before, snapshot())
	require.ErrorContains(t, m.VerifyAll(ctx), "has not been applied")
	requireAdvance(t, ctx, m, "", 1)
	require.NoError(t, m.VerifyAll(ctx))
	require.Equal(t, before, snapshot())
	fixed := definition()
	require.Contains(t, fixed, "FROM public.user_contact_methods")
	require.Contains(t, fixed, "SET search_path TO 'pg_catalog'")

	requireLowerTarget(t, ctx, m, "notification-response")
	require.Equal(t, fixed, definition())
	require.Equal(t, before, snapshot())
	require.NoError(t, m.VerifyAll(ctx))

	enforcementExec(t, ctx, db, move, f.actor, other.org)
	require.EqualValues(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM users u
		JOIN user_organization_assignments a ON a.user_id=u.id
		WHERE u.id=$1 AND u.alert_status_log_contact_method_id=$2 AND a.effective_organization_id=$3`, f.actor, cm, other.org))
}
