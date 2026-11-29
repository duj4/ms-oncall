package smoke

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/test/smoke/harness"
)

const productAuditFixture = alertOrganizationSQL + `
INSERT INTO users (id, name, email, role)
VALUES ({{uuid "org-admin"}}, 'Audit Org Admin', '', 'user'),
       ({{uuid "second-owner"}}, 'Audit Second Owner', '', 'user');
INSERT INTO schedules(id, organization_id, name, time_zone)
VALUES ({{uuid "schedule-a"}}, {{smokeOrganizationID}}, 'Audit Schedule', 'Etc/UTC');
INSERT INTO user_contact_methods(id, user_id, name, type, value, disabled, private)
VALUES ({{uuid "cm-a"}}, {{uuid "user-a"}}, 'Audit Contact', 'EMAIL', 'audit-existing@example.invalid', false, true),
       ({{uuid "cm-b"}}, {{uuid "second-owner"}}, 'Other Contact', 'EMAIL', 'audit-other@example.invalid', false, true);
`

type productAuditFixtureApp struct {
	*harness.Harness
	db                  *sql.DB
	oa, member, pa, org string
}

func newProductAuditFixture(t *testing.T) productAuditFixtureApp {
	t.Helper()
	h := harness.NewHarness(t, productAuditFixture, "")
	t.Cleanup(h.Close)
	pauseStepOrganizationEngine(t, h)
	a := productAuditFixtureApp{h, h.App().DB(), h.UUID("org-admin"), h.UUID("user-a"), h.UUID("admin-a"), harness.SmokeOrganizationID}
	a.exec(t, `UPDATE user_organization_assignments SET organization_role='ORG_ADMIN' WHERE user_id=$1`, a.oa)
	var n int
	var tail, system string
	require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT count(*),max(id),(pg_control_system()).system_identifier::text FROM gorp_migrations`).Scan(&n, &tail, &system))
	require.Equal(t, 310, n)
	require.Equal(t, "20261129115415-product-audit-v1.sql", tail)
	require.NotEmpty(t, system)
	t.Logf("application PostgreSQL system SHA-256 %x", sha256.Sum256([]byte(system)))
	return a
}

func (a productAuditFixtureApp) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := a.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
}

func (a productAuditFixtureApp) mutate(t *testing.T, actor, op, stmt string, args ...any) json.RawMessage {
	t.Helper()
	result := a.GraphQLQueryUserT(t, actor, fmt.Sprintf(stmt, args...))
	if len(result.Errors) != 0 {
		// Audit test inputs can contain synthetic markers. Diagnostics never
		// print mutation variables, GraphQL result bodies, or raw errors.
		t.Fatalf("%s: GraphQL returned %d errors", op, len(result.Errors))
	}
	return result.Data
}

func (a productAuditFixtureApp) root(t *testing.T, kind, actor, authRole, target string) uuid.UUID {
	t.Helper()
	var attempt uuid.UUID
	var role string
	ok := false
	require.NoError(t, a.db.QueryRowContext(t.Context(), `
		SELECT attempt_id, authority_role, actor_kind='human' AND request_id IS NOT NULL AND
		  authority_source='current_local_user_organization_at_admission' AND
		  target_organization_id=$4 AND home_organization_id=$4 AND outcome='committed' AND reason_code='created'
		FROM global_root_create_audit_events WHERE root_type=$1 AND actor_id=$2 AND root_id=$3`,
		kind, actor, target, a.org).Scan(&attempt, &role, &ok))
	require.Equal(t, authRole, role)
	require.True(t, ok)
	return attempt
}

type productWitness struct {
	id, parent, owner, org string
	sequence               int64
	attempt                uuid.UUID
	fields                 int
}

func (a productAuditFixtureApp) witness(t *testing.T, op, actor string, want productWitness) productWitness {
	t.Helper()
	var got productWitness
	var ok bool
	query := `SELECT coalesce(target_id::text,''),coalesce(parent_id::text,''),coalesce(target_owner_id::text,''),
		coalesce(target_organization_id::text,''),coalesce(target_sequence_id,0),attempt_id,field_mask,
		actor_kind='human' AND authority_source='current_local_user_organization_at_admission'
		AND actor_home_organization_id=$3 AND request_id IS NOT NULL AND reason_code='applied'
		FROM product_audit_events WHERE operation=$1 AND actor_id=$2 AND outcome='committed'`
	args := []any{op, actor, a.org}
	if want.id != "" {
		query += " AND target_id=$4"
		args = append(args, want.id)
	}
	query += " ORDER BY recorded_at DESC LIMIT 1"
	require.NoError(t, a.db.QueryRowContext(t.Context(), query, args...).Scan(
		&got.id, &got.parent, &got.owner, &got.org, &got.sequence, &got.attempt, &got.fields, &ok), op)
	require.True(t, ok, op)
	require.NotEqual(t, uuid.Nil, got.attempt, op)
	require.Equal(t, want.org, got.org, op)
	if want.id != "" {
		require.Equal(t, want.id, got.id, op)
	}
	if want.parent != "" {
		require.Equal(t, want.parent, got.parent, op)
	}
	if want.owner != "" {
		require.Equal(t, want.owner, got.owner, op)
	}
	if want.attempt != uuid.Nil {
		require.Equal(t, want.attempt, got.attempt, op)
	}
	if want.fields != 0 {
		require.Equal(t, want.fields, got.fields, op)
	}
	return got
}

func (a productAuditFixtureApp) persistedID(t *testing.T, query string, args ...any) string {
	t.Helper()
	var id string
	require.NoError(t, a.db.QueryRowContext(t.Context(), query, args...).Scan(&id))
	require.NotEmpty(t, id)
	return id
}

func TestProductAuditRootsAndConfiguration(t *testing.T) {
	a := newProductAuditFixture(t)
	a.mutate(t, a.oa, "A02", `mutation { createService(input:{name:"Product Audit Service", escalationPolicyID:%q,
	  newIntegrationKeys:[{name:"Nested Audit Key",type:generic}]}) { id } }`, a.UUID("policy-a"))
	svc := a.persistedID(t, "SELECT id FROM services WHERE name='Product Audit Service'")
	attempt := a.root(t, "service", a.oa, "org_admin", svc)
	a.witness(t, "integration_key.create", a.oa, productWitness{
		id:     a.persistedID(t, "SELECT audit_resource_id FROM integration_keys WHERE service_id=$1", svc),
		parent: svc, org: a.org, attempt: attempt,
	})
	a.mutate(t, a.oa, "A04/A14/A16", `mutation { createEscalationPolicy(input:{name:"Product Audit Policy",
	  steps:[{delayMinutes:4,newSchedule:{name:"Nested Audit Schedule",timeZone:"UTC",
	    targets:[{newRotation:{name:"Rotation owned by schedule",timeZone:"UTC",type:daily,start:%q,userIDs:[%q]},rules:[{}]}]}},
	         {delayMinutes:4,newRotation:{name:"Nested Audit Rotation",timeZone:"UTC",type:daily,start:%q,userIDs:[%q]}},
	         {delayMinutes:4,newSchedule:{name:"Nested Audit Schedule Two",timeZone:"UTC"}}]}) { id } }`,
		a.Now().Format(time.RFC3339), a.member, a.Now().Format(time.RFC3339), a.member)
	policy := a.persistedID(t, "SELECT id FROM escalation_policies WHERE name='Product Audit Policy'")
	attempt = a.root(t, "escalation_policy", a.oa, "org_admin", policy)
	for _, stepName := range []string{"0", "1", "2"} {
		step := a.persistedID(t, "SELECT id FROM escalation_policy_steps WHERE escalation_policy_id=$1 AND step_number=$2", policy, stepName)
		a.witness(t, "escalation_policy_step.create", a.oa, productWitness{id: step, parent: policy, org: a.org, attempt: attempt})
		a.witness(t, "escalation_policy_action.create", a.oa, productWitness{
			id: a.persistedID(t, "SELECT id FROM escalation_policy_actions WHERE escalation_policy_step_id=$1", step), parent: step, org: a.org, attempt: attempt,
		})
	}
	require.Equal(t, attempt, a.root(t, "schedule", a.oa, "org_admin", a.persistedID(t, "SELECT id FROM schedules WHERE name='Nested Audit Schedule'")))
	require.Equal(t, attempt, a.root(t, "rotation", a.oa, "org_admin", a.persistedID(t, "SELECT id FROM rotations WHERE name='Nested Audit Rotation'")))
	require.Equal(t, "3", a.persistedID(t, `SELECT count(*)::text
	  FROM escalation_policy_steps step
	  JOIN escalation_policy_actions action ON action.escalation_policy_step_id=step.id
	  JOIN product_audit_events e ON e.target_id=action.id AND e.parent_id=step.id
	    AND e.operation='escalation_policy_action.create' AND e.outcome='committed' AND e.attempt_id=$2
	    AND e.related_id=coalesce(action.schedule_id,action.rotation_id)
	    AND e.related_type=CASE WHEN action.schedule_id IS NOT NULL THEN 'schedule' ELSE 'rotation' END
	  JOIN global_root_create_audit_events root ON root.root_id=e.related_id AND root.parent_step_id=step.id
	    AND root.root_type=e.related_type AND root.attempt_id=e.attempt_id AND root.outcome='committed'
	    AND root.target_organization_id=e.target_organization_id AND e.target_organization_id=$3
	  WHERE step.escalation_policy_id=$1`, policy, attempt, a.org))
	grandchild := a.persistedID(t, "SELECT id FROM rotations WHERE name='Rotation owned by schedule'")
	require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM global_root_create_audit_events
	  WHERE root_id=$1 AND attempt_id=$2 AND parent_step_id IS NULL AND outcome='committed'`, grandchild, attempt))
	require.Equal(t, "0", a.persistedID(t, `SELECT count(*)::text FROM escalation_policy_actions WHERE rotation_id=$1`, grandchild))

	a.mutate(t, a.oa, "A06/A17", `mutation { createSchedule(input:{name:"Audit Top Schedule",timeZone:"UTC",
	  targets:[{target:{type:user,id:%q},rules:[{}]}]}){id} }`, a.member)
	sch := a.persistedID(t, "SELECT id FROM schedules WHERE name='Audit Top Schedule'")
	attempt = a.root(t, "schedule", a.oa, "org_admin", sch)
	rule := a.persistedID(t, "SELECT id FROM schedule_rules WHERE schedule_id=$1", sch)
	a.witness(t, "schedule_rule.create", a.oa, productWitness{id: rule, parent: sch, org: a.org, attempt: attempt})
	a.mutate(t, a.oa, "A08", `mutation { createRotation(input:{name:"Audit Top Rotation",timeZone:"UTC",type:daily,start:%q,userIDs:[%q]}){id} }`, a.Now().Format(time.RFC3339), a.member)
	a.root(t, "rotation", a.oa, "org_admin", a.persistedID(t, "SELECT id FROM rotations WHERE name='Audit Top Rotation'"))

	a.mutate(t, a.oa, "A13", `mutation { updateEscalationPolicy(input:{id:%q,description:"Safe audit metadata"}) }`, policy)
	var desc string
	require.NoError(t, a.db.QueryRowContext(t.Context(), "SELECT description FROM escalation_policies WHERE id=$1", policy).Scan(&desc))
	require.Equal(t, "Safe audit metadata", desc)
	a.witness(t, "escalation_policy.update", a.oa, productWitness{id: policy, org: a.org})

	a.mutate(t, a.oa, "A14", `mutation { createEscalationPolicyStep(input:{escalationPolicyID:%q,delayMinutes:7}){id} }`, policy)
	step := a.persistedID(t, "SELECT id FROM escalation_policy_steps WHERE escalation_policy_id=$1 AND delay=7", policy)
	a.witness(t, "escalation_policy_step.create", a.oa, productWitness{id: step, parent: policy, org: a.org})
	a.mutate(t, a.oa, "A15", `mutation { updateEscalationPolicyStep(input:{id:%q,delayMinutes:8,targets:[{type:user,id:%q}]}) }`, step, a.member)
	w := a.witness(t, "escalation_policy_step.update", a.oa, productWitness{id: step, parent: policy, org: a.org})
	a.witness(t, "escalation_policy_action.create", a.oa, productWitness{
		id: a.persistedID(t, "SELECT id FROM escalation_policy_actions WHERE escalation_policy_step_id=$1 AND user_id=$2", step, a.member), parent: step, org: a.org, attempt: w.attempt,
	})
	a.mutate(t, a.oa, "A17", `mutation { updateScheduleTarget(input:{scheduleID:%q,target:{type:user,id:%q},rules:[{}]}) }`, sch, a.member)
	a.witness(t, "schedule_target.update", a.oa, productWitness{id: a.member, parent: sch, org: a.org})
	a.witness(t, "schedule_rule.update", a.oa, productWitness{id: rule, parent: sch, org: a.org})

	a.mutate(t, a.pa, "A09/A12", `mutation { updateService(input:{id:%q,description:"Audit changed service",escalationPolicyID:%q}) }`, svc, policy)
	require.Equal(t, policy, a.persistedID(t, "SELECT escalation_policy_id FROM services WHERE id=$1", svc))
	var serviceAudit int
	require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT count(*) FROM service_update_audit_events
	  WHERE service_id=$1 AND actor_id=$2 AND target_organization_id=$3 AND outcome='committed'`, svc, a.pa, a.org).Scan(&serviceAudit))
	require.Equal(t, 1, serviceAudit)
	denied := a.GraphQLQueryUserT(t, a.oa, fmt.Sprintf(`mutation { updateService(input:{id:%q,escalationPolicyID:%q}) }`, svc, a.UUID("policy-b")))
	require.NotEmpty(t, denied.Errors)
	require.Equal(t, policy, a.persistedID(t, "SELECT escalation_policy_id FROM services WHERE id=$1", svc))
	denied = a.GraphQLQueryUserT(t, a.member, fmt.Sprintf(`mutation { createService(input:{name:"Forbidden Audit",escalationPolicyID:%q}){id} }`, policy))
	require.NotEmpty(t, denied.Errors)
	var n int
	require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT count(*) FROM services WHERE name='Forbidden Audit'`).Scan(&n))
	require.Zero(t, n)
}

func TestProductAuditSelfServiceAndPlatform(t *testing.T) {
	a := newProductAuditFixture(t)
	cm := a.UUID("cm-a")
	a.mutate(t, a.member, "A19", `mutation { updateUserContactMethod(input:{id:%q,name:"Audited metadata"}) }`, cm)
	require.Equal(t, "Audited metadata", a.persistedID(t, "SELECT name FROM user_contact_methods WHERE id=$1", cm))
	a.witness(t, "contact_method.update", a.member, productWitness{id: cm, owner: a.member, org: a.org, fields: 1})
	a.mutate(t, a.member, "A27", `mutation { updateUser(input:{id:%q,name:"Audited profile"}) }`, a.member)
	require.Equal(t, "Audited profile", a.persistedID(t, "SELECT name FROM users WHERE id=$1", a.member))
	a.witness(t, "user.update", a.member, productWitness{id: a.member, owner: a.member, org: a.org, fields: 1})

	a.mutate(t, a.member, "A18/A24", `mutation { createUserContactMethod(input:{userID:%q,type:EMAIL,
	  value:"d09-product-audit-contact-marker@example.invalid",name:"Audited new CM",private:true,
	  newUserNotificationRule:{delayMinutes:9}}) { id } }`, a.member)
	newCM := a.persistedID(t, "SELECT id FROM user_contact_methods WHERE name='Audited new CM'")
	c := a.witness(t, "contact_method.create", a.member, productWitness{id: newCM, owner: a.member, org: a.org})
	rule := a.persistedID(t, "SELECT id FROM user_notification_rules WHERE contact_method_id=$1 AND delay_minutes=9", newCM)
	a.witness(t, "notification_rule.create", a.member, productWitness{id: rule, owner: a.member, org: a.org, parent: newCM, attempt: c.attempt})
	a.mutate(t, a.member, "A23", `mutation { createUserNotificationRule(input:{userID:%q,contactMethodID:%q,delayMinutes:1}){id} }`, a.member, cm)
	rule = a.persistedID(t, "SELECT id FROM user_notification_rules WHERE contact_method_id=$1 AND delay_minutes=1", cm)
	a.witness(t, "notification_rule.create", a.member, productWitness{id: rule, owner: a.member, org: a.org, parent: cm})

	a.mutate(t, a.member, "A20", `mutation { sendContactMethodVerification(input:{contactMethodID:%q}) }`, newCM)
	a.witness(t, "contact_method.send_verification", a.member, productWitness{id: newCM, owner: a.member, org: a.org})
	var code int
	require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT code FROM user_verification_codes WHERE contact_method_id=$1`, newCM).Scan(&code))
	a.mutate(t, a.member, "A21", `mutation { verifyContactMethod(input:{contactMethodID:%q,code:%d}) }`, newCM, code)
	a.witness(t, "contact_method.verify", a.member, productWitness{id: newCM, owner: a.member, org: a.org})
	require.Equal(t, "false", a.persistedID(t, "SELECT disabled::text FROM user_contact_methods WHERE id=$1", newCM))
	a.mutate(t, a.member, "A22", `mutation { testContactMethod(id:%q) }`, cm)
	a.witness(t, "contact_method.test", a.member, productWitness{id: cm, owner: a.member, org: a.org})

	sch := a.UUID("schedule-a")
	start := a.Now().Add(time.Hour)
	a.mutate(t, a.member, "A25", `mutation { createUserOverride(input:{scheduleID:%q,start:%q,end:%q,addUserID:%q}){id} }`,
		sch, start.Format(time.RFC3339), start.Add(time.Hour).Format(time.RFC3339), a.member)
	over := a.persistedID(t, "SELECT id FROM user_overrides WHERE tgt_schedule_id=$1", sch)
	a.witness(t, "user_override.create", a.member, productWitness{id: over, parent: sch, org: a.org})
	a.mutate(t, a.member, "A26", `mutation { updateUserOverride(input:{id:%q,end:%q}) }`, over, start.Add(2*time.Hour).Format(time.RFC3339))
	a.witness(t, "user_override.update", a.member, productWitness{id: over, parent: sch, org: a.org, fields: 2})

	a.mutate(t, a.pa, "A28", `mutation { updateUser(input:{id:%q,name:"Audited by PA"}) }`, a.member)
	a.witness(t, "user.update", a.pa, productWitness{id: a.member, owner: a.member, org: a.org})
	const pw = "D09-synthetic-password-marker!2026"
	a.mutate(t, a.pa, "A29", `mutation { createUser(input:{username:"d09-local-audit-user",password:%q}){id} }`, pw)
	user := a.persistedID(t, "SELECT user_id FROM auth_basic_users WHERE username='d09-local-audit-user'")
	a.witness(t, "user.create", a.pa, productWitness{id: user, owner: user})
	a.mutate(t, a.pa, "A28-role", `mutation { updateUser(input:{id:%q,role:admin}) }`, user)
	require.Equal(t, "admin", a.persistedID(t, `SELECT role::text FROM users WHERE id=$1`, user))
	a.witness(t, "user.update", a.pa, productWitness{id: user, owner: user, fields: 4})
	a.mutate(t, a.member, "A30", `mutation { addAuthSubject(input:{userID:%q,providerID:"synthetic",subjectID:"D09-synthetic-subject-material"}) }`, a.member)
	sub := a.witness(t, "auth_subject.add", a.member, productWitness{id: a.member, owner: a.member, org: a.org})
	require.Positive(t, sub.sequence)
	a.mutate(t, a.member, "A31", `mutation { createBasicAuth(input:{userID:%q,username:"d09-owner-basic",password:%q}) }`, a.member, pw)
	basic := a.witness(t, "basic_auth.create", a.member, productWitness{id: a.member, owner: a.member, org: a.org})
	require.Positive(t, basic.sequence)
	a.mutate(t, a.member, "A32", `mutation { updateBasicAuth(input:{userID:%q,oldPassword:%q,password:"D09-new-synthetic-password-marker!2026"}) }`, a.member, pw)
	require.Equal(t, basic.sequence, a.witness(t, "basic_auth.update", a.member, productWitness{id: a.member, owner: a.member, org: a.org}).sequence)

	service := a.UUID("service-a")
	a.mutate(t, a.oa, "A33", `mutation { createIntegrationKey(input:{serviceID:%q,type:generic,name:"Audit Direct Key"}){auditResourceID} }`, service)
	safeKey := a.persistedID(t, "SELECT audit_resource_id FROM integration_keys WHERE name='Audit Direct Key'")
	a.witness(t, "integration_key.create", a.oa, productWitness{id: safeKey, parent: service, org: a.org})
	key := a.persistedID(t, "SELECT id FROM integration_keys WHERE name='Audit Direct Key'")

	for _, enabled := range []bool{true, true, false, false} {
		a.mutate(t, a.member, "A69", `mutation { setFavorite(input:{target:{type:schedule,id:%q},favorite:%t}) }`, sch, enabled)
	}
	f := a.witness(t, "favorite.set", a.member, productWitness{id: sch, owner: a.member, org: a.org})
	require.Equal(t, f.sequence, a.witness(t, "favorite.unset", a.member, productWitness{id: sch, owner: a.member, org: a.org}).sequence)
	a.mutate(t, a.pa, "A70", `mutation { setConfig(input:[{id:"OIDC.ClientSecret",value:"D09-synthetic-config-marker"}]) }`)
	a.witness(t, "platform_config.update", a.pa, productWitness{fields: 2})
	a.mutate(t, a.pa, "A71", `mutation { setSystemLimits(input:[{id:ParticipantsPerRotation,value:20}]) }`)
	a.witness(t, "system_limits.update", a.pa, productWitness{})
	require.Equal(t, "20", a.persistedID(t, `SELECT max::text FROM config_limits WHERE id='participants_per_rotation'`))

	raw := a.persistedID(t, "SELECT jsonb_agg(to_jsonb(e))::text FROM product_audit_events e")
	for _, marker := range []string{"d09-product-audit-contact-marker", "D09-synthetic-subject-material", pw, "D09-new-synthetic-password-marker", "D09-synthetic-config-marker", key} {
		require.False(t, strings.Contains(raw, marker), "secret marker in persisted audit")
	}
	foreign := a.GraphQLQueryUserT(t, a.member, fmt.Sprintf(`mutation { updateUserContactMethod(input:{id:%q,private:false}) }`, a.UUID("cm-b")))
	require.NotEmpty(t, foreign.Errors)
	require.Equal(t, "true", a.persistedID(t, "SELECT private::text FROM user_contact_methods WHERE id=$1", a.UUID("cm-b")))

	a.exec(t, `CREATE FUNCTION product_audit_test_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
	  IF NEW.outcome='committed' AND NEW.operation='user.update' THEN
	    RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='D09-synthetic-audit-error-marker';
	  END IF;
	  RETURN NEW;
	END $$;
	CREATE TRIGGER product_audit_test_reject BEFORE INSERT ON product_audit_events
	FOR EACH ROW EXECUTE FUNCTION product_audit_test_reject()`)
	acknowledgedError := a.ExpectBackendError("product audit persistence unavailable")
	rejected := a.GraphQLQueryUserT(t, a.member, fmt.Sprintf(`mutation { updateUser(input:{id:%q,name:"Rollback Control"}) }`, a.member))
	acknowledgedError()
	require.NotEmpty(t, rejected.Errors)
	wire, err := json.Marshal(rejected.Errors)
	require.NoError(t, err)
	require.False(t, bytes.Contains(wire, []byte("D09-synthetic-audit-error-marker")))
	require.Equal(t, "Audited by PA", a.persistedID(t, "SELECT name FROM users WHERE id=$1", a.member))
	var observed int
	require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT count(*) FROM product_audit_events
	  WHERE operation='user.update' AND actor_id=$1 AND outcome='tx_failed' AND reason_code='audit_write_failed'
	    AND target_id=$1 AND target_owner_id=$1 AND target_organization_id=$2 AND actor_home_organization_id=$2
	    AND authority_source='current_local_user_organization_at_admission'`, a.member, a.org).Scan(&observed))
	require.Equal(t, 1, observed)

	badCode := a.GraphQLQueryUserT(t, a.member, fmt.Sprintf(`mutation{verifyContactMethod(input:{contactMethodID:%q,code:100000})}`, a.UUID("cm-a")))
	require.NotEmpty(t, badCode.Errors)
	require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM product_audit_events
	  WHERE operation='contact_method.verify' AND outcome='validation_failed'
	    AND actor_id=$1 AND target_id=$2 AND target_owner_id=$1 AND target_organization_id=$3`, a.member, a.UUID("cm-a"), a.org))
	require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM product_audit_events
	  WHERE operation='contact_method.update' AND outcome<>'committed' AND actor_id=$1
	    AND target_id IS NULL AND target_owner_id IS NULL AND target_organization_id IS NULL`, a.member))

	a.exec(t, `CREATE FUNCTION product_audit_reject_business() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
	   RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='fixture business rejection';
	 END $$;
	 CREATE TRIGGER product_audit_reject_business BEFORE UPDATE ON users
	 FOR EACH ROW EXECUTE FUNCTION product_audit_reject_business()`)
	expected := a.ExpectBackendError("GraphQL operation failed")
	failed := a.GraphQLQueryUserT(t, a.member, fmt.Sprintf(`mutation {updateUser(input:{id:%q,name:"Business rollback"})}`, a.member))
	expected()
	require.NotEmpty(t, failed.Errors)
	require.Equal(t, "Audited by PA", a.persistedID(t, "SELECT name FROM users WHERE id=$1", a.member))
	require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM product_audit_events
	  WHERE operation='user.update' AND outcome='tx_failed' AND reason_code='write_failed'
	    AND actor_id=$1 AND target_id=$1 AND target_owner_id=$1 AND target_organization_id=$2`, a.member, a.org))
}

// Real authenticated requests are the oracle for the Alert History extensions.
func TestProductAuditAlertHistory(t *testing.T) {
	a := newProductAuditFixture(t)
	svc := a.UUID("service-a")
	a.mutate(t, a.pa, "A63", `mutation { createAlert(input:{serviceID:%q,summary:"D09 Human Alert",dedup:"human-audit-test"}){id} }`, svc)
	id := a.persistedID(t, "SELECT id::text FROM alerts WHERE summary='D09 Human Alert'")
	check := func(operation, event, actor, kind string) {
		t.Helper()
		var ok bool
		var n int
		require.NoError(t, a.db.QueryRowContext(t.Context(), `
		  SELECT count(*),coalesce(bool_and(product_audit->>'actor_id'=$4 AND product_audit->>'actor_kind'=$5
		  AND product_audit->>'outcome'='committed' AND product_audit ? 'request_id' AND product_audit ? 'attempt_id'
		  AND audit_target_organization_id=$6),false)
		  FROM alert_logs WHERE alert_id=$1 AND product_audit->>'operation'=$2 AND event=$3`,
			id, operation, event, actor, kind, a.org).Scan(&n, &ok))
		require.Equal(t, 1, n, operation)
		require.True(t, ok, operation)
	}
	check("alert.create", "created", a.pa, "human")
	a.mutate(t, a.member, "A64", `mutation { updateAlerts(input:{alertIDs:[%s],newStatus:StatusAcknowledged}){id} }`, id)
	check("alert.acknowledge", "acknowledged", a.member, "human")
	require.Equal(t, "active", a.persistedID(t, "SELECT status::text FROM alerts WHERE id=$1", id))
	a.mutate(t, a.member, "A65", `mutation { updateAlerts(input:{alertIDs:[%s],newStatus:StatusClosed}){id} }`, id)
	check("alert.close", "closed", a.member, "human")
	require.Equal(t, "closed", a.persistedID(t, "SELECT status::text FROM alerts WHERE id=$1", id))

	key := uuid.NewString()
	a.exec(t, `INSERT INTO integration_keys(id,type,name,service_id) VALUES($1,'generic','Synthetic Audit Ingress',$2)`, key, svc)
	safeKey := a.persistedID(t, "SELECT audit_resource_id FROM integration_keys WHERE id=$1", key)
	for _, action := range []string{"trigger", "trigger", "trigger", "close"} {
		body := fmt.Sprintf(`{"summary":"D09 Machine Alert","dedup":"machine-audit-test","action":%q}`, action)
		req, err := http.NewRequestWithContext(t.Context(), "POST", a.URL()+"/api/v2/generic/incoming", strings.NewReader(body))
		if err != nil {
			t.Fatal("build synthetic ingress request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal("send synthetic ingress request")
		}
		b, err := io.ReadAll(response.Body)
		require.NoError(t, response.Body.Close())
		require.NoError(t, err)
		require.Equal(t, 200, response.StatusCode)
		require.False(t, bytes.Contains(b, []byte(key)), "raw integration credential in ingress response")
	}
	id = a.persistedID(t, "SELECT id::text FROM alerts WHERE summary='D09 Machine Alert'")
	for _, event := range []string{"created", "duplicate_suppressed", "closed"} {
		check("alert.integration_ingress", event, safeKey, "machine")
	}
	require.Equal(t, "0", a.persistedID(t, `SELECT count(*)::text FROM alert_logs WHERE alert_id=$1 AND sub_integration_key_id IS NOT NULL`, id))
	require.Equal(t, "3", a.persistedID(t, `SELECT count(*)::text FROM alert_logs WHERE alert_id=$1 AND sub_integration_key_audit_id=$2`, id, safeKey))
	// Use a legacy row to verify the read bridge without rewriting historical facts.
	a.exec(t, `INSERT INTO alert_logs(alert_id,event,message,sub_type,sub_integration_key_id)
		VALUES($1,'created','','integration_key',$2)`, id, key)
	logID := a.persistedID(t, `SELECT id::text FROM alert_logs WHERE alert_id=$1 AND sub_integration_key_id=$2`, id, key)
	n, err := strconv.Atoi(logID)
	require.NoError(t, err)
	entry, err := a.App().AlertLogStore.FindOne(permission.SystemContext(t.Context(), "ProductAuditHistory"), n)
	require.NoError(t, err)
	require.NotNil(t, entry.Subject())
	require.True(t, entry.Subject().ID == safeKey, "old History exposes only a safe IntegrationKey identity")
	history := a.GraphQLQueryUserT(t, a.member, fmt.Sprintf(`query{alert(id:%s){recentEvents{nodes{message}}}}`, id))
	require.Empty(t, history.Errors)
	require.True(t, bytes.Contains(history.Data, []byte("Synthetic Audit Ingress")))
	require.False(t, bytes.Contains(history.Data, []byte(key)), "raw credential in History response")

}

func TestProductAuditManagedAlertsAndIngress(t *testing.T) {
	a := newProductAuditFixture(t)
	service := a.UUID("service-a")
	policy := a.UUID("policy-a")
	a.exec(t, `INSERT INTO alerts (id,service_id,summary,status,dedup_key) VALUES
	(501,$1,'Escalate audit','triggered','user:1:escalate-test'),
	(502,$1,'Match audit','triggered','user:1:match-test'),
	(503,$1,'Service audit','triggered','user:1:service-test')`, service)
	a.exec(t, `INSERT INTO escalation_policy_state(alert_id,escalation_policy_id,service_id)
	VALUES(501,$1,$2) ON CONFLICT(alert_id) DO NOTHING`, policy, service)
	a.mutate(t, a.oa, "A68-escalate", `mutation { escalateAlerts(input:[501]){alertID} }`)
	a.mutate(t, a.oa, "A68-match", `mutation { closeMatchingAlert(input:{serviceID:%q,dedup:"match-test"}) }`, service)
	a.mutate(t, a.oa, "A68-service-ack", `mutation { updateAlertsByService(input:{serviceID:%q,newStatus:StatusAcknowledged}) }`, service)
	a.mutate(t, a.oa, "A68-service-close", `mutation { updateAlertsByService(input:{serviceID:%q,newStatus:StatusClosed}) }`, service)

	type fact struct {
		id               int
		operation, event string
	}
	for _, f := range []fact{
		{501, "alert.escalate", "escalation_request"},
		{502, "alert.close_matching", "closed"},
		{503, "alert.acknowledge_service", "acknowledged"},
		{503, "alert.close_service", "closed"},
	} {
		var count int
		require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT count(*) FROM alert_logs
		WHERE alert_id=$1 AND product_audit->>'operation'=$2 AND event=$3 AND product_audit->>'actor_id'=$4
		AND product_audit->>'authority_role'='org_admin' AND product_audit->>'outcome'='committed'
		AND audit_target_organization_id=$5 AND (product_audit->>'request_id')::uuid IS NOT NULL`,
			f.id, f.operation, f.event, a.oa, a.org).Scan(&count))
		require.Equal(t, 1, count, f.operation)
	}
	require.Equal(t, "closed", a.persistedID(t, `SELECT status::text FROM alerts WHERE id=503`))

	a.exec(t, `CREATE FUNCTION test_reject_product_alert_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF NEW.product_audit->>'operation'='alert.create' THEN
			RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='D09-synthetic-alert-db-error';
		END IF;
		RETURN NEW;
	END $$;
	CREATE TRIGGER test_reject_product_alert_audit BEFORE INSERT ON alert_logs
	FOR EACH ROW EXECUTE FUNCTION test_reject_product_alert_audit()`)
	acknowledgedError := a.ExpectBackendError("product audit persistence unavailable")
	resp := a.GraphQLQueryUserT(t, a.pa, fmt.Sprintf(`mutation { createAlert(input:{serviceID:%q,summary:"Audit roll back alert"}){id} }`, service))
	acknowledgedError()
	require.NotEmpty(t, resp.Errors)
	wire, err := json.Marshal(resp.Errors)
	require.NoError(t, err)
	require.False(t, bytes.Contains(wire, []byte("D09-synthetic-alert-db-error")))
	require.Equal(t, "0", a.persistedID(t, `SELECT count(*)::text FROM alerts WHERE summary='Audit roll back alert'`))

	grafanaKey, emailKey := uuid.NewString(), uuid.NewString()
	a.exec(t, `INSERT INTO integration_keys(id,type,name,service_id) VALUES($1,'grafana','Synthetic Grafana',$3),($2,'email','Synthetic SMTP',$3)`, grafanaKey, emailKey, service)
	grafanaBody := `{"ruleName":"D09 Grafana Audit","ruleId":901,"message":"synthetic Grafana integration","state":"alerting","title":"Synthetic","ruleUrl":"synthetic"}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, a.URL()+"/api/v2/grafana/incoming", strings.NewReader(grafanaBody))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+grafanaKey)
	req.Header.Set("Content-Type", "application/json")
	result, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal("send Grafana verification request")
	}
	require.Equal(t, 200, result.StatusCode)
	require.NoError(t, result.Body.Close())
	a.SendMail("d09-smtp-source@example.invalid", emailKey+"@"+a.Config().EmailIngressDomain(), "D09 SMTP Audit", "synthetic inbox audit")

	for _, k := range []string{grafanaKey, emailKey} {
		var count int
		require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT count(*) FROM alert_logs l
		JOIN integration_keys k ON l.sub_integration_key_audit_id=k.audit_resource_id
		WHERE k.id=$1 AND l.event='created' AND l.sub_integration_key_id IS NULL
		  AND l.product_audit->>'operation'='alert.integration_ingress'
		  AND l.product_audit->>'actor_id'=k.audit_resource_id::text
		  AND l.audit_target_organization_id=$2`, k, a.org).Scan(&count))
		require.Equal(t, 1, count)
	}
}

func TestProductAuditNativeDependencies(t *testing.T) {
	a := newProductAuditFixture(t)
	orgB := a.UUID("org-b")
	foreignUser := a.UUID("second-owner")
	a.exec(t, `UPDATE user_organization_assignments SET effective_organization_id=$2,
	effective_normal_organization_id=$2 WHERE user_id=$1`, foreignUser, orgB)
	a.exec(t, `INSERT INTO schedules(id,organization_id,name,time_zone)
	VALUES($1,$2,'Foreign Audit Schedule','Etc/UTC')`, a.UUID("schedule-b"), orgB)
	a.exec(t, `INSERT INTO rotations(id,organization_id,name,type,start_time,time_zone)
	VALUES($1,$2,'Foreign Audit Rotation','daily',now(),'Etc/UTC')`, a.UUID("rotation-b"), orgB)
	a.exec(t, `INSERT INTO integration_keys(id,type,name,service_id)
	VALUES($1,'generic','Foreign Audit Key',$2)`, a.UUID("key-b"), a.UUID("service-b"))
	a.exec(t, `INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes)
	VALUES($1,$2,$3,0),($4,$5,$6,0)`, a.UUID("nr-a"), a.member, a.UUID("cm-a"), a.UUID("nr-b"), foreignUser, a.UUID("cm-b"))
	keyID := a.persistedID(t, `SELECT audit_resource_id FROM integration_keys WHERE id=$1`, a.UUID("key-b"))
	items := []struct{ id, kind, targets string }{
		{"A45", "CONTACT_METHOD", fmt.Sprintf(`{type:CONTACT_METHOD,id:%q},{type:CONTACT_METHOD,id:%q}`, a.UUID("cm-a"), a.UUID("cm-b"))},
		{"A46", "NOTIFICATION_RULE", fmt.Sprintf(`{type:NOTIFICATION_RULE,id:%q},{type:NOTIFICATION_RULE,id:%q}`, a.UUID("nr-a"), a.UUID("nr-b"))},
		{"A47", "SERVICE", a.UUID("service-b")},
		{"A48", "ESCALATION_POLICY", a.UUID("policy-b")},
		{"A49", "SCHEDULE", a.UUID("schedule-b")},
		{"A50", "ROTATION", a.UUID("rotation-b")},
		{"A51", "INTEGRATION_KEY", keyID},
		{"A52", "USER", foreignUser},
	}
	for _, item := range items {
		t.Run(item.id, func(t *testing.T) {
			targets := item.targets
			if item.id != "A45" && item.id != "A46" {
				targets = fmt.Sprintf(`{type:%s,id:%q}`, item.kind, targets)
			}
			query := fmt.Sprintf(`query{deletionPreview(input:{operation:DELETE_RESOURCES,targets:[%s]},first:20){complete canProceed}}`, targets)
			response := a.GraphQLQueryUserT(t, a.pa, query)
			raw, err := json.Marshal(response)
			require.NoError(t, err)
			if len(response.Errors) > 0 {
				require.True(t, bytes.Contains(raw, []byte("UNAVAILABLE")), "expected the native profile refusal")
				t.Log("native preview UNAVAILABLE")
				return
			}
			require.False(t, bytes.Contains(raw, []byte(`"canProceed":true`)), "operation now reaches the Native writer and needs independent verification")
			t.Log("native preview blocked by policy")
		})
	}
	require.Equal(t, "2", a.persistedID(t, `SELECT count(*)::text FROM user_contact_methods WHERE id IN ($1,$2)`, a.UUID("cm-a"), a.UUID("cm-b")))
	require.Equal(t, "2", a.persistedID(t, `SELECT count(*)::text FROM user_notification_rules WHERE id IN ($1,$2)`, a.UUID("nr-a"), a.UUID("nr-b")))
}
