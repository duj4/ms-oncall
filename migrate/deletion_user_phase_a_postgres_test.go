package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	ds "github.com/target/goalert/deletionsafety"
	collector "github.com/target/goalert/deletionsafety/postgres"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/user"
	audit "github.com/target/goalert/user/deleteaudit"
)

// Phase A characterizations are investigation evidence, not a User profile.
// In particular they never manufacture a carrier or bypass the deletion guard.
type userPhaseAFixture struct {
	org, user uuid.UUID
	users     *user.Store
	schedules *schedule.Store
}

func newUserPhaseAFixture(t *testing.T, ctx context.Context, db *sql.DB) userPhaseAFixture {
	t.Helper()
	orgs := organization.NewStore(db)
	org, err := orgs.CreateNormal(ctx, organization.CreateNormalOrganizationInput{
		DisplayName: "User Phase A", CanonicalName: "user-phase-a-" + uuid.NewString(),
		CorporateMappingKey: uuid.NewString(), TimeZone: "Asia/Shanghai",
	})
	require.NoError(t, err)
	users, err := user.NewStore(ctx, db)
	require.NoError(t, err)
	u, err := users.Insert(ctx, &user.User{Name: "User Phase A", Role: permission.RoleUser})
	require.NoError(t, err)
	id := uuid.MustParse(u.ID)
	_, err = orgs.CreateUserOrganizationAssignment(ctx, organization.CreateUserOrganizationAssignmentInput{
		UserID: id, UserOrganizationAssignmentValues: organization.UserOrganizationAssignmentValues{
			EffectiveOrganizationID: org.ID, EffectiveOrganizationClassification: organization.ClassificationNormal,
			Role: organization.OrganizationRoleMember, MappingOutcome: organization.MappingOutcomeExactlyOne,
			Evaluation: organization.AssignmentEvaluation{AuthoritativeEvaluatedAt: time.Now(), SourceConfigVersion: "user-phase-a", MatchedCount: 1},
		},
	})
	require.NoError(t, err)
	schedules, err := schedule.NewStore(ctx, db, users)
	require.NoError(t, err)
	return userPhaseAFixture{org: org.ID, user: id, users: users, schedules: schedules}
}

func (f userPhaseAFixture) newSchedule(t *testing.T, ctx context.Context) uuid.UUID {
	t.Helper()
	s, err := f.schedules.Create(ctx, &schedule.Schedule{OrganizationID: f.org, Name: "schedule-" + uuid.NewString(), TimeZone: time.UTC})
	require.NoError(t, err)
	return uuid.MustParse(s.ID)
}

func userPhaseATemp(id uuid.UUID) schedule.TemporarySchedule {
	start := time.Now().UTC().Truncate(time.Minute).Add(time.Hour)
	return schedule.TemporarySchedule{Start: start, End: start.Add(time.Hour), Shifts: []schedule.FixedShift{{Start: start, End: start.Add(time.Hour), UserID: id.String()}}}
}

func userPhaseATx(t *testing.T, ctx context.Context, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout='1s'`)
	require.NoError(t, err)
	return tx
}

func TestPostgresDeletionUserPhaseASessionIdentityContract(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "UserPhaseA")
	f := newUserPhaseAFixture(t, ctx, db)
	handler, err := auth.NewHandler(ctx, db, auth.HandlerConfig{UserStore: f.users})
	require.NoError(t, err)
	token, err := handler.CreateSession(ctx, "synthetic-user-phase-a", f.user.String())
	require.NoError(t, err)
	var safe uuid.UUID
	var rawProjection, safeProjection []byte
	var key string
	var hasSafeField, rawValid, renamedSafeValid bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT audit_resource_id,
 jsonb_build_object('id',id,'user_id',user_id,'row_version',xmin::text::bigint),
 jsonb_build_object('audit_resource_id',audit_resource_id,'user_id',user_id,'row_version',xmin::text::bigint),
 user_delete_projection('user_session')->>'key',
 (user_delete_projection('user_session')->'fields') ? 'audit_resource_id'
 FROM auth_user_sessions WHERE id=$1`, token.ID).Scan(&safe, &rawProjection, &safeProjection, &key, &hasSafeField))
	// Credentials remain synthetic and in memory; assertion failures must not
	// print either identity or the projection containing the credential.
	require.True(t, safe != uuid.Nil && safe != token.ID)
	require.Equal(t, "id", key)
	require.False(t, hasSafeField)
	require.NoError(t, audit.ValidateSnapshot("user_session", token.ID.String(), rawProjection))
	require.Error(t, audit.ValidateSnapshot("user_session", safe.String(), safeProjection))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT user_delete_snapshot_valid($1::jsonb,'user_session'),user_delete_snapshot_valid($2::jsonb,'user_session')`, string(rawProjection), string(safeProjection)).Scan(&rawValid, &renamedSafeValid))
	require.True(t, rawValid)
	require.False(t, renamedSafeValid)
	root := ds.Resource{Kind: ds.ResourceUser, ID: f.user.String()}
	facts, err := collectDeletion(t, ctx, db, root, collector.Limits{})
	require.NoError(t, err)
	require.Equal(t, ds.DependenciesComplete, facts.Collection.Completeness)
	var found bool
	for _, d := range facts.Collection.Dependencies {
		if d.Relationship == ds.RelationshipUserIdentity && d.Referencing.Kind == ds.ResourceUserSession {
			found = d.Referencing.ID == safe.String()
			require.True(t, d.Referencing.ID != token.ID.String())
		}
	}
	require.True(t, found, "Preview uses the SD9 safe identity; historical v1 keeps its physical-id meaning")
	t.Log("CONFIRMED: historical SD8 v1 physical-id projection and SD9 safe identity remain distinct; v2 capture is tested separately")
}

func TestPostgresDeletionUserPhaseAFailClosed(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "UserPhaseA")
	f := newUserPhaseAFixture(t, ctx, db)
	// User-only is now admitted; direct Store calls remain uncertified.
	for _, audited := range []bool{false, true} {
		tx := userPhaseATx(t, ctx, db)
		var err error
		if audited {
			_, err = f.users.DeleteManyForAuditTx(ctx, tx, []string{f.user.String()}, audit.Event{}, nil)
		} else {
			err = f.users.DeleteManyTx(ctx, tx, []string{f.user.String()})
		}
		enforceCode(t, err, ds.DeletionUnavailable)
		require.NoError(t, tx.Rollback())
	}
	require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM users WHERE id=$1`, f.user))
	require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_organization_assignments WHERE user_id=$1`, f.user))
	require.Zero(t, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_delete_audit_events WHERE outcome='committed'`))
}

func TestPostgresDeletionUserPhaseAJSONUserLockGap(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "UserPhaseA")
	f := newUserPhaseAFixture(t, ctx, db)
	for _, first := range []string{"user_lock_first", "writer_first"} {
		t.Run(first, func(t *testing.T) {
			id := f.newSchedule(t, ctx)
			rootTx, writer := userPhaseATx(t, ctx, db), userPhaseATx(t, ctx, db)
			lock := func() error {
				var present bool
				return rootTx.QueryRowContext(ctx, `SELECT true FROM users WHERE id=$1 FOR UPDATE NOWAIT`, f.user).Scan(&present)
			}
			write := func() error {
				return f.schedules.SetTemporaryScheduleScoped(ctx, writer, id, userPhaseATemp(f.user), &f.org)
			}
			if first == "user_lock_first" {
				require.NoError(t, lock())
				var pg *pgconn.PgError
				require.ErrorAs(t, write(), &pg)
				require.Equal(t, "55P03", pg.Code)
				require.NoError(t, writer.Commit(), "Store savepoint removes failed initial INSERT")
				require.Zero(t, enforcementCount(t, ctx, db, `SELECT count(*) FROM schedule_data WHERE schedule_id=$1`, id))
				require.NoError(t, rootTx.Rollback())
				require.NoError(t, f.schedules.SetTemporaryScheduleScoped(ctx, nil, id, userPhaseATemp(f.user), &f.org))
			} else {
				require.NoError(t, write())
				var pg *pgconn.PgError
				require.ErrorAs(t, lock(), &pg)
				require.Equal(t, "55P03", pg.Code)
				require.NoError(t, rootTx.Rollback())
				require.NoError(t, writer.Commit())
			}
			require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM schedule_data WHERE schedule_id=$1 AND data->'V1'->'TemporarySchedules'->0->'Shifts'->0->>'UserID'=$2`, id, f.user.String()))
		})
	}
	t.Log("REGRESSION CLOSED: real Store and User UPDATE locks conflict in both orders; User Root admission remains closed")
}

func TestPostgresDeletionUserPhaseAJSONOldReadGap(t *testing.T) {
	base, uri, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "UserPhaseA")
	f := newUserPhaseAFixture(t, ctx, db)
	id := f.newSchedule(t, ctx)
	conf, err := uri.ConnConfig()
	require.NoError(t, err)
	barrier := &nrQueryBarrier{needle: "SELECT organization_id FROM public.schedules WHERE id=$1 FOR SHARE NOWAIT", arrived: make(chan struct{}), resume: make(chan struct{})}
	conf.Tracer = barrier
	traced := sql.OpenDB(stdlib.GetConnector(*conf))
	defer traced.Close()
	store, err := schedule.NewStore(ctx, traced, f.users)
	require.NoError(t, err)
	done := make(chan error, 1)
	defer func() { // release the Writer before closing its pool on any failure
		select {
		case <-barrier.resume:
		default:
			close(barrier.resume)
		}
	}()
	go func() { done <- store.SetTemporaryScheduleScoped(ctx, nil, id, userPhaseATemp(f.user), &f.org) }()
	select {
	case <-barrier.arrived:
	case err := <-done:
		require.NoError(t, err)
		t.Fatal("Writer did not reach its post-validation SQL barrier")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	rootTx := userPhaseATx(t, ctx, db)
	var present bool
	require.NoError(t, rootTx.QueryRowContext(ctx, `SELECT true FROM users WHERE id=$1 FOR UPDATE NOWAIT`, f.user).Scan(&present))
	require.True(t, present)
	close(barrier.resume)
	var pg *pgconn.PgError
	require.ErrorAs(t, <-done, &pg)
	require.Equal(t, "55P03", pg.Code)
	require.Zero(t, enforcementCount(t, ctx, db, `SELECT count(*) FROM schedule_data WHERE schedule_id=$1`, id))
	require.NoError(t, rootTx.Rollback())
	t.Log("REGRESSION CLOSED: ordinary affiliation read completed, then a concurrent User UPDATE lock rejects the final reference check")
}

func TestPostgresDeletionUserPhaseANormalJSONShape(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "UserPhaseA")
	f := newUserPhaseAFixture(t, ctx, db)
	id := f.newSchedule(t, ctx)
	require.NoError(t, f.schedules.SetOnCallNotificationRulesScoped(ctx, nil, id, []schedule.OnCallNotificationRule{}, &f.org))
	var normalNull bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT data->'V1'->'TemporarySchedules'='null'::jsonb FROM schedule_data WHERE schedule_id=$1`, id).Scan(&normalNull))
	require.True(t, normalNull)
	root := ds.Resource{Kind: ds.ResourceUser, ID: f.user.String()}
	facts, err := collectDeletion(t, ctx, db, root, collector.Limits{})
	require.NoError(t, err)
	require.Equal(t, ds.DependenciesComplete, facts.Collection.Completeness)
	t.Log("REGRESSION CLOSED: normal Store null TemporarySchedules is complete and contains no User reference")
}

func TestPostgresDeletionUserPhaseACatalog(t *testing.T) {
	ctx, _, db := boundedAuditDB(t, len(Names()))
	rows, err := db.QueryContext(ctx, `SELECT c.conrelid::regclass::text,a.attname,format_type(a.atttypid,a.atttypmod),c.confdeltype::text,c.condeferrable,c.condeferred,
		cardinality(c.conkey)=1 AND c.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.confrelid AND attname='id')] AND c.convalidated
 FROM pg_constraint c JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey)
 WHERE c.contype='f' AND c.confrelid='public.users'::regclass ORDER BY 1,2`)
	require.NoError(t, err)
	defer rows.Close()
	var inbound []string
	for rows.Next() {
		var table, column, typ, action string
		var deferrable, deferred, referencesID bool
		require.NoError(t, rows.Scan(&table, &column, &typ, &action, &deferrable, &deferred, &referencesID))
		require.True(t, referencesID)
		require.Equal(t, "uuid", typ)
		require.False(t, deferrable)
		require.False(t, deferred)
		t.Logf("User FK: %s.%s %s ON DELETE=%s DEFERRABLE=%t DEFERRED=%t", table, column, typ, action, deferrable, deferred)
		inbound = append(inbound, table+"."+column+":"+action)
	}
	require.NoError(t, rows.Err())
	require.ElementsMatch(t, []string{
		"auth_basic_users.user_id:c", "auth_subjects.user_id:c", "auth_user_sessions.user_id:c",
		"ep_step_on_call_users.user_id:c", "escalation_policy_actions.user_id:c",
		"gql_api_keys.created_by:n", "gql_api_keys.deleted_by:n", "gql_api_keys.updated_by:n",
		"notification_policy_cycles.user_id:c", "outgoing_messages.user_id:c", "personal_graphql_api_keys.user_id:c",
		"rotation_participants.user_id:c", "schedule_on_call_users.user_id:c", "schedule_rules.tgt_user_id:c",
		"user_calendar_subscriptions.user_id:c", "user_contact_methods.user_id:c", "user_favorites.tgt_user_id:c",
		"user_favorites.user_id:c", "user_notification_rules.user_id:c", "user_organization_assignments.user_id:c",
		"user_overrides.add_user_id:c", "user_overrides.remove_user_id:c",
	}, inbound)
	require.NoError(t, rows.Close())
	var outbound, deferred bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT c.condeferrable,c.condeferred FROM pg_constraint c JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey) WHERE c.contype='f' AND c.conrelid='public.users'::regclass AND a.attname='alert_status_log_contact_method_id' AND c.confrelid='public.user_contact_methods'::regclass AND c.confdeltype='n'
 AND cardinality(c.conkey)=1 AND c.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.confrelid AND attname='id')] AND c.convalidated`).Scan(&outbound, &deferred))
	require.True(t, outbound)
	require.False(t, deferred)
	identities, err := db.QueryContext(ctx, `SELECT c.conrelid::regclass::text,c.contype::text,a.attname,format_type(a.atttypid,a.atttypmod)
 FROM pg_constraint c JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey)
 WHERE c.contype IN ('p','u') AND c.conrelid=ANY(ARRAY['public.users'::regclass,'public.auth_subjects'::regclass,'public.auth_basic_users'::regclass,'public.auth_user_sessions'::regclass,'public.user_favorites'::regclass,'public.schedule_data'::regclass]) ORDER BY 1,2,3`)
	require.NoError(t, err)
	defer identities.Close()
	var keys []string
	for identities.Next() {
		var table, constraint, column, typ string
		require.NoError(t, identities.Scan(&table, &constraint, &column, &typ))
		keys = append(keys, table+" "+constraint+" "+column+" "+typ)
		t.Logf("Identity: %s %s %s %s", table, constraint, column, typ)
	}
	require.NoError(t, identities.Err())
	require.NoError(t, identities.Close())
	require.ElementsMatch(t, []string{
		"users p id uuid", "auth_basic_users p user_id uuid", "auth_basic_users u id bigint", "auth_basic_users u username text",
		"auth_subjects p provider_id text", "auth_subjects p subject_id text", "auth_subjects u id bigint",
		"auth_user_sessions p id uuid", "auth_user_sessions u audit_resource_id uuid",
		"schedule_data p schedule_id uuid", "schedule_data u id bigint", "user_favorites u id bigint",
		"user_favorites u user_id uuid", "user_favorites u tgt_escalation_policy_id uuid",
		"user_favorites u user_id uuid", "user_favorites u tgt_rotation_id uuid",
		"user_favorites u user_id uuid", "user_favorites u tgt_schedule_id uuid",
		"user_favorites u user_id uuid", "user_favorites u tgt_service_id uuid",
		"user_favorites u user_id uuid", "user_favorites u tgt_user_id uuid",
	}, keys)

	var triggers []byte
	require.NoError(t, db.QueryRowContext(ctx, `SELECT jsonb_agg(pg_get_triggerdef(t.oid) ORDER BY tgname)
		FROM pg_trigger t WHERE tgrelid='public.users'::regclass AND NOT tgisinternal`).Scan(&triggers))
	var definitions []string
	require.NoError(t, json.Unmarshal(triggers, &definitions))
	require.Equal(t, []string{
		"CREATE TRIGGER notification_user_response_version BEFORE UPDATE OF role ON public.users FOR EACH ROW EXECUTE FUNCTION notification_user_response_version()",
		"CREATE TRIGGER personal_key_version_user_update BEFORE UPDATE OF role, personal_key_authority_version ON public.users FOR EACH ROW EXECUTE FUNCTION personal_key_version_on_user_update()",
		"CREATE TRIGGER trg_enforce_status_update_same_user BEFORE INSERT OR UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION fn_enforce_status_update_same_user()",
	}, definitions)
	require.Equal(t, 3, enforcementCount(t, ctx, db, `SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
		WHERE tgrelid='public.users'::regclass AND NOT tgisinternal AND tgenabled='O'
		AND p.pronamespace='public'::regnamespace AND p.proconfig @> ARRAY['search_path=pg_catalog']`))

	f := newServiceProfileFixture(t, ctx, db)
	other := newBoundedFixture(t, ctx, db)
	cm := uuid.New()
	enforcementExec(t, ctx, db, `INSERT INTO user_contact_methods(id,user_id,name,dest,pending)
		VALUES($1,$2,'Status','{"Type":"builtin-smtp-email","Args":{"email_address":"status@example.invalid"}}',false)`, cm, f.actor)
	const setContact = `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`
	enforcementExec(t, ctx, db, setContact, f.actor, cm)
	_, err = db.ExecContext(ctx, setContact, f.user, cm)
	require.Equal(t, "alert_status_user_id_match", requireSQLState(t, err, "23514").ConstraintName)
	require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM users WHERE id=$1 AND alert_status_log_contact_method_id IS NULL`, f.user))

	type versions struct {
		key      int64
		response uuid.UUID
	}
	read := func(role string, org uuid.UUID) versions {
		t.Helper()
		var v versions
		require.NoError(t, db.QueryRowContext(ctx, `SELECT u.personal_key_authority_version,u.membership_response_version
			FROM users u JOIN user_organization_assignments a ON a.user_id=u.id
			JOIN user_contact_methods c ON c.user_id=u.id AND c.id=u.alert_status_log_contact_method_id
			WHERE u.id=$1 AND u.role=$2 AND a.effective_organization_id=$3 AND c.id=$4`, f.actor, role, org, cm).Scan(&v.key, &v.response))
		require.NotEqual(t, uuid.Nil, v.response)
		return v
	}
	start := read("user", f.org)
	setRole := func(role string) versions {
		t.Helper()
		enforcementExec(t, ctx, db, `UPDATE users SET role=$2 WHERE id=$1`, f.actor, role)
		return read(role, f.org)
	}
	require.Equal(t, start, setRole("user"))
	admin := setRole("admin")
	require.Equal(t, versions{start.key + 1, start.response}, admin)
	_, err = db.ExecContext(ctx, `UPDATE users SET personal_key_authority_version=$2 WHERE id=$1`, f.actor, start.key)
	require.Equal(t, "Personal Key authority version cannot decrease", requireSQLState(t, err, "23514").Message)
	require.Equal(t, admin, read("admin", f.org))

	inactive := setRole("unknown")
	require.Equal(t, admin.key+1, inactive.key)
	require.NotEqual(t, admin.response, inactive.response)
	active := setRole("user")
	require.Equal(t, inactive.key+1, active.key)
	require.NotEqual(t, inactive.response, active.response)
	require.NotEqual(t, start.response, active.response)

	// Both assignment triggers update users under a pg_catalog-only search path.
	enforcementExec(t, ctx, db, `UPDATE user_organization_assignments SET effective_organization_id=$2,
		effective_normal_organization_id=$2 WHERE user_id=$1`, f.actor, other.org)
	moved := read("user", other.org)
	require.Equal(t, active.key+1, moved.key)
	require.NotEqual(t, active.response, moved.response)
}
