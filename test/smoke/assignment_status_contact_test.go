package smoke

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/test/smoke/harness"
)

type assignmentVersions struct {
	key                 int64
	membership, contact uuid.UUID
}

func statusVersions(t *testing.T, db gadb.DBTX, user, cm string) assignmentVersions {
	t.Helper()
	var v assignmentVersions
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT u.personal_key_authority_version,
		u.membership_response_version, c.contact_response_version
		FROM users u JOIN user_contact_methods c ON c.user_id=u.id AND c.id=u.alert_status_log_contact_method_id
		WHERE u.id=$1 AND c.id=$2`, user, cm).Scan(&v.key, &v.membership, &v.contact))
	return v
}

func (v assignmentVersions) requireMembershipChange(t *testing.T, next assignmentVersions) {
	t.Helper()
	require.Equal(t, v.key+1, next.key)
	require.NotEqual(t, v.membership, next.membership)
	require.Equal(t, v.contact, next.contact)
}

func TestAssignmentStatusContactAuthority(t *testing.T) {
	f := newPersonalFixture(t)
	db := f.h.App().DB()
	user, cm := f.h.UUID("om"), f.h.UUID("cm-om")
	a, b := f.h.UUID("s2-org-a"), f.h.UUID("s2-org-b")
	exec := func(q string, args ...any) {
		t.Helper()
		s2Exec(t, f.s2Fixture, q, args...)
	}
	versions := func() assignmentVersions { return statusVersions(t, db, user, cm) }
	const identity = `{currentOrganizationContext{userID homeOrganization{id} homeOrgRole isPlatformAdmin}}`
	checkHome := func(home, role string, pa bool) {
		t.Helper()
		r := f.human(t, "om", identity)
		r.requireOK(t, "currentOrganizationContext")
		require.JSONEq(t, fmt.Sprintf(`{"userID":%q,"homeOrganization":{"id":%q},"homeOrgRole":%q,"isPlatformAdmin":%t}`,
			user, home, role, pa), string(r.data["currentOrganizationContext"]))
	}
	const move = `UPDATE user_organization_assignments SET effective_organization_id=$2,
		effective_normal_organization_id=$2 WHERE user_id=$1`
	// No status setting. Both moves must persist without fabricating one.
	exec(move, user, b)
	checkHome(b, "ORG_MEMBER", false)
	exec(move, user, a)
	checkHome(a, "ORG_MEMBER", false)
	require.EqualValues(t, 1, sd8Scalar(t, f.h, `SELECT count(*) FROM users WHERE id=$1 AND alert_status_log_contact_method_id IS NULL`, user))
	exec(`UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, user, cm)
	initial := versions()
	member := f.issue(t, "om", nil)
	exec(`UPDATE user_organization_assignments SET source_config_version='new-mapping' WHERE user_id=$1`, user)
	require.Equal(t, initial, versions())
	f.gql(t, member.Token, identity).requireOK(t, "currentOrganizationContext")

	// The new versions are visible to the writer only. Explicit rollback and
	// a subsequent invalid relationship must undo the entire assignment.
	for _, invalid := range []bool{false, true} {
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(t.Context(), move, user, b)
		require.NoError(t, err)
		initial.requireMembershipChange(t, statusVersions(t, tx, user, cm))
		require.Equal(t, initial, versions())
		if invalid {
			_, err = tx.ExecContext(t.Context(), `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, user, f.h.UUID("cm-b"))
			requireAssignmentConstraint(t, err, "23514", "alert_status_user_id_match")
		}
		require.NoError(t, tx.Rollback())
		require.Equal(t, initial, versions())
		checkHome(a, "ORG_MEMBER", false)
		f.gql(t, member.Token, identity).requireOK(t, "currentOrganizationContext")
	}

	exec(`UPDATE user_organization_assignments SET organization_role='ORG_ADMIN' WHERE user_id=$1`, user)
	admin := versions()
	require.Equal(t, assignmentVersions{initial.key + 1, initial.membership, initial.contact}, admin)
	checkHome(a, "ORG_ADMIN", false)
	require.Equal(t, http.StatusUnauthorized, f.gql(t, member.Token, identity).status)
	key := f.issue(t, "om", nil)
	update := func(org, name string) personalResult {
		return f.human(t, "om", fmt.Sprintf(`mutation{updateService(input:{id:%q,name:%q})}`, f.h.UUID("svc-"+org), name))
	}
	denyForeign := func(org string) {
		t.Helper()
		service := f.h.UUID("svc-" + org)
		const state = `SELECT row(name,xmin)::text FROM services WHERE id=$1`
		before := s2Scalar(t, f.s2Fixture, state, service)
		observed := f.h.ExpectBackendError("sql: no rows in result set")
		update(org, "Rejected foreign update").requireDenied(t)
		observed()
		require.Equal(t, before, s2Scalar(t, f.s2Fixture, state, service))
	}
	update("a", "Assigned admin A").requireOK(t, "updateService")
	denyForeign("b")
	f.gql(t, key.Token, identity).requireOK(t, "currentOrganizationContext")
	exec(move, user, b)
	moved := versions()
	admin.requireMembershipChange(t, moved)
	checkHome(b, "ORG_ADMIN", false)
	denyForeign("a")
	update("b", "Assigned admin B").requireOK(t, "updateService")
	require.Equal(t, http.StatusUnauthorized, f.gql(t, key.Token, identity).status)
	exec(move, user, a)
	restored := versions()
	moved.requireMembershipChange(t, restored)
	require.NotEqual(t, admin.membership, restored.membership)
	checkHome(a, "ORG_ADMIN", false)
	require.Equal(t, http.StatusUnauthorized, f.gql(t, key.Token, identity).status)
	require.EqualValues(t, 1, sd8Scalar(t, f.h, `SELECT count(*) FROM personal_graphql_api_keys
		WHERE id=$1 AND user_id=$2 AND home_organization_id=$3 AND authority_version=$4 AND revoked_at IS NULL`, key.Key.ID, user, a, admin.key))
	require.EqualValues(t, 2, sd8Scalar(t, f.h, `SELECT count(DISTINCT service_id) FROM service_update_audit_events
		WHERE actor_id=$1 AND outcome='committed' AND home_organization_id=target_organization_id
		AND ((home_organization_id=$2 AND service_id=$3) OR (home_organization_id=$4 AND service_id=$5))`, user, a, f.h.UUID("svc-a"), b, f.h.UUID("svc-b")))

	exec(`UPDATE user_organization_assignments SET effective_organization_id=$2,
		effective_normal_organization_id=NULL, effective_organization_classification='DEFAULT',
		organization_role='NONE', mapping_outcome='ZERO', matched_count=0 WHERE user_id=$1`, user, organization.DefaultOrganizationID)
	def := versions()
	restored.requireMembershipChange(t, def)
	checkHome(organization.DefaultOrganizationID, "NONE", false)
	update("a", "Rejected Default update").requireDenied(t)
	exec(`UPDATE users SET role='admin' WHERE id=$1`, user)
	checkHome(organization.DefaultOrganizationID, "NONE", true)
	pa := versions()
	require.Equal(t, assignmentVersions{def.key + 1, def.membership, def.contact}, pa)
	platform := f.issue(t, "om", nil)
	exec(`UPDATE user_organization_assignments SET mapping_outcome='MULTIPLE',matched_count=2 WHERE user_id=$1`, user)
	checkHome(organization.DefaultOrganizationID, "NONE", true)
	require.Equal(t, pa, versions())
	f.gql(t, platform.Token, identity).requireOK(t, "currentOrganizationContext")

	// Exercise DELETE and the real initial-assignment Store with the same global User.
	exec(`DELETE FROM user_organization_assignments WHERE user_id=$1`, user)
	removed := versions()
	pa.requireMembershipChange(t, removed)
	require.Equal(t, http.StatusUnauthorized, f.gql(t, platform.Token, identity).status)
	_, err := f.h.App().OrganizationStore.CreateUserOrganizationAssignment(t.Context(), organization.CreateUserOrganizationAssignmentInput{
		UserID: uuid.MustParse(user),
		UserOrganizationAssignmentValues: organization.UserOrganizationAssignmentValues{
			EffectiveOrganizationID: uuid.MustParse(a), EffectiveOrganizationClassification: organization.ClassificationNormal,
			Role: organization.OrganizationRoleMember, MappingOutcome: organization.MappingOutcomeExactlyOne,
			Evaluation: organization.AssignmentEvaluation{AuthoritativeEvaluatedAt: time.Now(), SourceConfigVersion: "restored", MatchedCount: 1},
		},
	})
	require.NoError(t, err)
	removed.requireMembershipChange(t, versions())
	checkHome(a, "ORG_MEMBER", true)
	require.Equal(t, http.StatusUnauthorized, f.gql(t, platform.Token, identity).status)
	require.Equal(t, http.StatusUnauthorized, f.gql(t, member.Token, identity).status)
}

func requireAssignmentConstraint(t *testing.T, err error, code, name string) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, code, pgErr.Code)
	require.Equal(t, name, pgErr.ConstraintName)
}

func TestAssignmentStatusContactIntegrity(t *testing.T) {
	h := cmnrHarness(t, true, "ORG_MEMBER")
	fixture := cmnrSeed(t, h)
	db := h.App().DB()
	user, cm := cmnrUser("alice"), fixture.cm[0]
	sd8Exec(t, h, `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, user, cm)
	before := statusVersions(t, db, user, cm)
	contacts := cmnrSnapshot(t, db)
	// Both same-organization mistakes and cross-organization mistakes are
	// rejected by owner identity. A nonexistent contact still hits the FK.
	_, err := db.ExecContext(t.Context(), `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, user, fixture.cm[3])
	requireAssignmentConstraint(t, err, "23514", "alert_status_user_id_match")
	_, err = db.ExecContext(t.Context(), `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, user, uuid.New())
	requireAssignmentConstraint(t, err, "23503", "users_alert_status_log_contact_method_id_fkey")
	_, err = db.ExecContext(t.Context(), `INSERT INTO user_notification_rules(user_id,contact_method_id,delay_minutes) VALUES($1,$2,9)`, user, fixture.cm[3])
	requireAssignmentConstraint(t, err, "23514", "notification_rule_user_id_match")
	_, err = db.ExecContext(t.Context(), `UPDATE user_organization_assignments SET effective_organization_id=$2 WHERE user_id=$1`, user, cmnrUser("org-b"))
	requireAssignmentConstraint(t, err, "23514", "user_organization_assignments_mapping_truth")
	require.Equal(t, before, statusVersions(t, db, user, cm))
	require.Equal(t, contacts, cmnrSnapshot(t, db))

	// A concurrent user-row lock must fence the nested version updates.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	blocker, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback() }()
	var pid int
	require.NoError(t, blocker.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM users WHERE id=$1 FOR UPDATE`, user).Scan(&pid))
	writer, err := db.Conn(ctx)
	require.NoError(t, err)
	defer writer.Close()
	var writerPID int
	require.NoError(t, writer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID))
	done := make(chan struct{})
	var writeErr error
	go func() {
		defer close(done)
		_, writeErr = writer.ExecContext(ctx, `UPDATE user_organization_assignments SET effective_organization_id=$2,
			effective_normal_organization_id=$2 WHERE user_id=$1`, user, cmnrUser("org-b"))
	}()
	defer func() { cancel(); <-done }()
	sd8WaitLock(t, db, writerPID, pid)
	require.Equal(t, before, statusVersions(t, db, user, cm))
	require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_organization_assignments WHERE user_id=$1 AND effective_organization_id=$2`, user, harness.SmokeOrganizationID))
	require.NoError(t, blocker.Rollback())
	<-done
	require.NoError(t, writeErr)
	before.requireMembershipChange(t, statusVersions(t, db, user, cm))
	require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_organization_assignments WHERE user_id=$1 AND effective_organization_id=$2`, user, cmnrUser("org-b")))
	require.Equal(t, contacts, cmnrSnapshot(t, db))
}
