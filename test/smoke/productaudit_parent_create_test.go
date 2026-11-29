package smoke

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/organization"
)

func TestProductAuditParentCreateAttribution(t *testing.T) {
	a := newProductAuditFixture(t)
	foreignOrg := a.UUID("org-b")
	foreignUser := a.UUID("second-owner")
	foreignSchedule := a.UUID("schedule-b")
	defaultUser := a.UUID("default-user")
	a.exec(t, `INSERT INTO schedules(id, organization_id, name, time_zone) VALUES ($1,$2,'Foreign Schedule','Etc/UTC')`, foreignSchedule, foreignOrg)
	a.exec(t, `INSERT INTO users(id, name, email, role) VALUES ($1,'Default Audit User','','user')`, defaultUser)
	a.exec(t, `INSERT INTO user_organization_assignments
		(user_id,effective_organization_id,effective_organization_classification,organization_role,mapping_outcome,source_config_version,matched_count,authoritative_evaluated_at)
		VALUES ($1,$2,'DEFAULT','NONE','ZERO','smoke',0,now())`, defaultUser, organization.DefaultOrganizationID)
	a.exec(t, `UPDATE user_organization_assignments SET
		effective_organization_id=$2,effective_organization_classification='DEFAULT',
		effective_normal_organization_id=NULL,organization_role='NONE',mapping_outcome='ZERO',matched_count=0
		WHERE user_id=$1`, a.pa, organization.DefaultOrganizationID)
	a.exec(t, `UPDATE user_organization_assignments SET
		effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`, foreignUser, foreignOrg)

	// Sequence increments survive a rollback and prove which real trigger
	// rejected each transaction. The success-audit trigger increments only
	// after it can see the newly inserted child in the business transaction.
	const privateMarker = "D09 synthetic parent attribution rejection"
	a.exec(t, `CREATE SEQUENCE d09_parent_insert_fault;
	CREATE SEQUENCE d09_parent_audit_fault;
	CREATE FUNCTION d09_parent_reject_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		PERFORM nextval('d09_parent_insert_fault');
		RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='`+privateMarker+`';
	END $$;
	CREATE FUNCTION d09_parent_reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$
	DECLARE inserted boolean;
	BEGIN
		IF NEW.outcome='committed' AND NEW.operation=TG_ARGV[0] THEN
			EXECUTE format('SELECT EXISTS (SELECT FROM %I WHERE id=$1 AND %I=$2)', TG_ARGV[1], TG_ARGV[2])
				INTO inserted USING NEW.target_id, NEW.parent_id;
			IF inserted THEN
				PERFORM nextval('d09_parent_audit_fault');
				RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='`+privateMarker+`';
			END IF;
		END IF;
		RETURN NEW;
	END $$`)

	step := func(parent string) string {
		return fmt.Sprintf(`mutation { node:createEscalationPolicyStep(input:{escalationPolicyID:%q,delayMinutes:7}){id} }`, parent)
	}
	start := a.Now().Add(time.Hour)
	overrideFields := fmt.Sprintf(`start:%q,end:%q`, start.Format(time.RFC3339), start.Add(time.Hour).Format(time.RFC3339))
	override := func(parent, participant string) string {
		return fmt.Sprintf(`mutation { node:createUserOverride(input:{scheduleID:%q,addUserID:%q,%s}){id} }`, parent, participant, overrideFields)
	}

	type identity struct{ actor, role, organizationRole, home string }
	defaultPA := identity{a.pa, "platform_admin", "NONE", organization.DefaultOrganizationID}
	member := identity{a.member, "org_member", "ORG_MEMBER", a.org}
	type scope struct{ parent, org string }
	seenRequests, seenAttempts := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for _, tc := range []struct {
		name, op, parentTable, childTable, parentColumn string
		target                                          scope
		actor                                           identity
		mutation                                        string
	}{
		{"A14", "escalation_policy_step.create", "escalation_policies", "escalation_policy_steps", "escalation_policy_id",
			scope{a.UUID("policy-b"), foreignOrg}, defaultPA, step(a.UUID("policy-b"))},
		{"A25", "user_override.create", "schedules", "user_overrides", "tgt_schedule_id",
			scope{a.UUID("schedule-a"), a.org}, member, override(a.UUID("schedule-a"), a.member)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			childState := func(t *testing.T) string {
				t.Helper()
				return a.persistedID(t, `SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY id), '[]'::jsonb)::text FROM `+tc.childTable+` c`)
			}
			parentState := func(t *testing.T) string {
				t.Helper()
				return a.persistedID(t, `SELECT to_jsonb(p)::text FROM `+tc.parentTable+` p WHERE id=$1`, tc.target.parent)
			}
			checkEvent := func(t *testing.T, who identity, target scope, outcome, reason, childID string, forbidden ...string) (uuid.UUID, uuid.UUID) {
				t.Helper()
				var gotID, gotParent, gotOrg, gotOutcome, gotReason, raw string
				var request, attempt uuid.UUID
				var authority, relatedFieldsEmpty bool
				require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT
					coalesce(target_id::text,''), coalesce(parent_id::text,''), coalesce(target_organization_id::text,''),
					outcome, reason_code, request_id, attempt_id,
					actor_kind='human' AND actor_id=$2 AND authority_role=$3 AND organization_role=$4
						AND actor_home_organization_id=$5 AND authority_source='current_local_user_organization_at_admission',
					target_owner_id IS NULL AND target_sequence_id IS NULL AND related_id IS NULL, to_jsonb(e)::text
					FROM product_audit_events e WHERE operation=$1 ORDER BY recorded_at DESC LIMIT 1`,
					tc.op, who.actor, who.role, who.organizationRole, who.home).Scan(
					&gotID, &gotParent, &gotOrg, &gotOutcome, &gotReason, &request, &attempt, &authority, &relatedFieldsEmpty, &raw))
				require.True(t, authority, "actual Human actor, current authority and home")
				require.True(t, relatedFieldsEmpty)
				require.Equal(t, outcome, gotOutcome)
				require.Equal(t, reason, gotReason)
				require.Equal(t, childID, gotID, "child identity")
				require.NotEqual(t, uuid.Nil, request)
				require.NotEqual(t, uuid.Nil, attempt)
				require.NotEqual(t, request, attempt)
				require.False(t, seenRequests[request], "one request per mutation")
				require.False(t, seenAttempts[attempt], "one attempt per mutation")
				seenRequests[request], seenAttempts[attempt] = true, true
				for _, marker := range append(forbidden, privateMarker, "D09-client-correlation") {
					require.False(t, strings.Contains(raw, marker), "private or caller-supplied detail in persistent audit")
				}
				require.Equal(t, target, scope{gotParent, gotOrg}, "trusted parent ID and actual target Organization")
				return request, attempt
			}
			send := func(t *testing.T, actor, query string) *stepOrganizationResponse {
				t.Helper()
				return stepOrganizationPost(t, a.Harness, map[string]any{"query": query,
					"extensions": map[string]string{"requestId": "D09-client-correlation", "attemptId": "D09-client-correlation"}},
					a.GraphQLToken(actor), false)
			}
			countEvents := func(t *testing.T, committed bool) int {
				t.Helper()
				var n int
				require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT count(*) FROM product_audit_events WHERE operation=$1 AND (outcome='committed' OR NOT $2)`, tc.op, committed).Scan(&n))
				return n
			}
			reject := func(t *testing.T, actor, query string, writesAudit bool, forbidden ...string) *stepOrganizationResponse {
				t.Helper()
				children, parent := childState(t), parentState(t)
				committed := countEvents(t, true)
				events := countEvents(t, false)
				result := send(t, actor, query)
				require.Len(t, result.Errors, 1)
				wire, err := json.Marshal(result)
				require.NoError(t, err)
				for _, marker := range append(forbidden, privateMarker, "D09-client-correlation") {
					require.False(t, strings.Contains(string(wire), marker), "private detail in GraphQL response")
				}
				require.Equal(t, children, childState(t))
				require.Equal(t, parent, parentState(t))
				require.Equal(t, committed, countEvents(t, true))
				if writesAudit {
					require.Equal(t, events+1, countEvents(t, false), "one durable failure event")
				} else {
					require.Equal(t, events, countEvents(t, false))
				}
				return result
			}
			faultCount := func(t *testing.T, sequence string) int {
				t.Helper()
				var n int
				require.NoError(t, a.db.QueryRowContext(t.Context(), `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM `+sequence).Scan(&n))
				return n
			}

			t.Run("BusinessInsert", func(t *testing.T) {
				before := faultCount(t, "d09_parent_insert_fault")
				a.exec(t, `CREATE TRIGGER d09_parent_insert AFTER INSERT ON `+tc.childTable+
					` FOR EACH ROW EXECUTE FUNCTION d09_parent_reject_insert()`)
				defer a.exec(t, `DROP TRIGGER d09_parent_insert ON `+tc.childTable)
				wait := a.ExpectBackendError("GraphQL operation failed")
				reject(t, tc.actor.actor, tc.mutation, true)
				wait()
				require.Equal(t, before+1, faultCount(t, "d09_parent_insert_fault"))
				checkEvent(t, tc.actor, tc.target, "tx_failed", "write_failed", "")
			})
			t.Run("AuditAppend", func(t *testing.T) {
				before := faultCount(t, "d09_parent_audit_fault")
				a.exec(t, fmt.Sprintf(`CREATE TRIGGER d09_parent_audit BEFORE INSERT ON product_audit_events
					FOR EACH ROW EXECUTE FUNCTION d09_parent_reject_audit('%s','%s','%s')`, tc.op, tc.childTable, tc.parentColumn))
				defer a.exec(t, `DROP TRIGGER d09_parent_audit ON product_audit_events`)
				wait := a.ExpectBackendError("product audit persistence unavailable")
				reject(t, tc.actor.actor, tc.mutation, true)
				wait()
				require.Equal(t, before+1, faultCount(t, "d09_parent_audit_fault"))
				checkEvent(t, tc.actor, tc.target, "tx_failed", "audit_write_failed", "")
			})
			t.Run("AuthorizationPrivacy", func(t *testing.T) {
				if tc.name == "A14" {
					admin := identity{a.oa, "org_admin", "ORG_ADMIN", a.org}
					reject(t, defaultUser, tc.mutation, false, tc.target.parent, tc.target.org)
					forbidden := reject(t, a.oa, tc.mutation, true, tc.target.parent, tc.target.org)
					require.Equal(t, "does not exist", forbidden.Errors[0].Message)
					checkEvent(t, admin, scope{}, "validation_failed", "invalid_fields", "", tc.target.parent, tc.target.org)
					missing := a.UUID("missing-policy")
					require.Equal(t, forbidden, reject(t, a.oa, step(missing), true, missing))
					checkEvent(t, admin, scope{}, "validation_failed", "invalid_fields", "", missing)
				} else {
					reject(t, defaultUser, tc.mutation, false, tc.target.parent, tc.target.org)
					reject(t, a.pa, tc.mutation, false, tc.target.parent, tc.target.org)
					forbidden := reject(t, a.member, override(foreignSchedule, a.member), true, foreignSchedule, foreignOrg)
					require.Equal(t, "schedule does not exist", forbidden.Errors[0].Message)
					checkEvent(t, member, scope{}, "validation_failed", "invalid_fields", "", foreignSchedule, foreignOrg)
					missing := a.UUID("missing-schedule")
					require.Equal(t, forbidden, reject(t, a.member, override(missing, a.member), true, missing))
					checkEvent(t, member, scope{}, "validation_failed", "invalid_fields", "", missing)
				}
			})
			if tc.name == "A25" {
				t.Run("ParticipantValidation", func(t *testing.T) {
					result := reject(t, a.member, override(tc.target.parent, foreignUser), true, foreignUser, foreignOrg)
					require.Equal(t, "user does not exist", result.Errors[0].Message)
					checkEvent(t, member, tc.target, "validation_failed", "invalid_fields", "", foreignUser, foreignOrg)
				})
			}
			t.Run("Success", func(t *testing.T) {
				result := send(t, tc.actor.actor, tc.mutation)
				require.Zero(t, len(result.Errors))
				var data struct{ Node struct{ ID string } }
				require.NoError(t, json.Unmarshal(result.Data, &data))
				require.NotEmpty(t, data.Node.ID)
				require.Equal(t, tc.target.parent, a.persistedID(t, `SELECT `+tc.parentColumn+` FROM `+tc.childTable+` WHERE id=$1`, data.Node.ID))
				require.Equal(t, tc.target.org, a.persistedID(t, `SELECT organization_id FROM `+tc.parentTable+` WHERE id=$1`, tc.target.parent))
				require.Equal(t, 1, countEvents(t, true))
				checkEvent(t, tc.actor, tc.target, "committed", "applied", data.Node.ID)
			})
			if tc.name == "A25" {
				t.Run("NestedDefaultPA", func(t *testing.T) {
					result := send(t, a.pa, fmt.Sprintf(`mutation {
						node:createSchedule(input:{name:"Default PA Audit Schedule",timeZone:"Etc/UTC",targetOrganizationID:%q,
						newUserOverrides:[{addUserID:%q,%s}]}){id}
					}`, foreignOrg, foreignUser, overrideFields))
					require.Zero(t, len(result.Errors))
					var data struct{ Node struct{ ID string } }
					require.NoError(t, json.Unmarshal(result.Data, &data))
					require.NotEmpty(t, data.Node.ID)
					parent := data.Node.ID
					child := a.persistedID(t, `SELECT id FROM user_overrides WHERE tgt_schedule_id=$1 AND add_user_id=$2`, parent, foreignUser)
					request, attempt := checkEvent(t, defaultPA, scope{parent, foreignOrg}, "committed", "applied", child)
					require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM global_root_create_audit_events
						WHERE root_id=$1 AND target_organization_id=$2 AND request_id=$3 AND attempt_id=$4 AND outcome='committed'`, parent, foreignOrg, request, attempt))
				})
			}
		})
	}
}
