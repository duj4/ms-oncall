package smoke

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/assignment"
	ds "github.com/target/goalert/deletionsafety"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/test/smoke/harness"
	audit "github.com/target/goalert/user/cmnrdeleteaudit"
	"github.com/target/goalert/user/contactmethod"
	"github.com/target/goalert/user/notificationrule"
)

func cmnrAuditRows(t *testing.T, h *harness.Harness) string {
	t.Helper()
	var rows string
	require.NoError(t, h.App().DB().QueryRow(`SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY event_id),'[]')::text FROM user_cmnr_delete_audit_events e`).Scan(&rows))
	return rows
}
func cmnrAuditCount(t *testing.T, h *harness.Harness, kind string) int {
	t.Helper()
	var n int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM user_cmnr_delete_audit_events WHERE record_kind=$1`, kind).Scan(&n))
	return n
}
func cmnrAuditQuery(cm, nr string) string {
	return fmt.Sprintf(`mutation{deleteAll(input:[{type:contactMethod,id:%q},{type:notificationRule,id:%q}])}`, cm, nr)
}

func TestCMNRDeleteAuditSignedHTTPB2AndHistory(t *testing.T) {
	for _, role := range []string{"ORG_MEMBER", "ORG_ADMIN"} {
		for _, private := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/private_%t", role, private), func(t *testing.T) {
				h := cmnrHarness(t, true, role)
				f := cmnrSeed(t, h)
				db := h.App().DB()
				var isolation string
				require.NoError(t, db.QueryRow(`SHOW transaction_isolation`).Scan(&isolation))
				t.Log("actual isolation", isolation)
				_, err := db.Exec(`UPDATE user_contact_methods SET private=$2,name='SYNTHETIC_NAME_SECRET' WHERE id=$1`, f.cm[0], private)
				require.NoError(t, err)
				for delay := 1; delay <= 2; delay++ {
					_, err = db.Exec(`INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes) VALUES($1,$2,$3,$4)`, uuid.New(), cmnrUser("alice"), f.cm[0], delay)
					require.NoError(t, err)
				}
				var subjectID int64
				require.NoError(t, db.QueryRow(`INSERT INTO auth_subjects(provider_id,subject_id,user_id,cm_id) VALUES('SYNTHETIC_PROVIDER_SECRET','SYNTHETIC_SUBJECT_SECRET',$1,$2) RETURNING id`, cmnrUser("bob"), f.cm[0]).Scan(&subjectID))
				_, err = db.Exec(`UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, cmnrUser("alice"), f.cm[0])
				require.NoError(t, err)
				actorID := cmnrUser("alice")
				beforeRows := cmnrSnapshot(t, db)
				r := h.GraphQLQueryUserT(t, actorID, cmnrAuditQuery(f.cm[0], f.nr[0]))
				require.NotEmpty(t, r.Errors)
				require.Equal(t, "DELETION_UNAVAILABLE", r.Errors[0].Extensions.Code)
				require.Equal(t, beforeRows, cmnrSnapshot(t, db))
				require.Zero(t, cmnrAuditCount(t, h, "success_witness"))

				cmQuery := nativeDelete("contactMethod", f.cm[0])
				r = h.GraphQLQueryUserT(t, actorID, cmQuery)
				require.NotEmpty(t, r.Errors)
				require.Equal(t, "DELETION_UNAVAILABLE", r.Errors[0].Extensions.Code)
				require.Equal(t, beforeRows, cmnrSnapshot(t, db))
				require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM auth_subjects WHERE id=$1 AND user_id=$2 AND cm_id=$3`, subjectID, cmnrUser("bob"), f.cm[0]))
				require.Zero(t, cmnrAuditCount(t, h, "success_witness"))

				// Use a same-owner subject and issue two supported operations.
				sd8Exec(t, h, `UPDATE auth_subjects SET user_id=$2 WHERE id=$1`, subjectID, actorID)
				nrQuery := nativeConfirmedQuery(t, h, actorID, "NOTIFICATION_RULE", []string{f.nr[0]}, nativeDelete("notificationRule", f.nr[0]))
				r = h.GraphQLQueryUserT(t, actorID, nrQuery)
				require.Empty(t, r.Errors)
				cmQuery = nativeConfirmedQuery(t, h, actorID, "CONTACT_METHOD", []string{f.cm[0]}, cmQuery)
				r = h.GraphQLQueryUserT(t, actorID, cmQuery)
				require.Empty(t, r.Errors)
				require.JSONEq(t, `{"deleteAll":true}`, string(r.Data))
				require.Equal(t, 2, cmnrAuditCount(t, h, "success_witness"))
				var actor, home, target, owner string
				var effectsRaw, relatedRaw string
				require.NoError(t, db.QueryRow(`SELECT actor_id,home_organization_id,target_organization_id,root_owner_user_id,effects::text,related_explicit_events::text FROM user_cmnr_delete_audit_events WHERE root_type='contact_method' AND record_kind='success_witness'`).Scan(&actor, &home, &target, &owner, &effectsRaw, &relatedRaw))
				require.Equal(t, cmnrUser("alice"), actor)
				require.Equal(t, actor, owner)
				require.Equal(t, harness.SmokeOrganizationID, home)
				require.Equal(t, home, target)
				var effects []audit.Effect
				require.NoError(t, json.Unmarshal([]byte(effectsRaw), &effects))
				require.Len(t, effects, 4)
				counts := map[string]int{}
				for _, e := range effects {
					counts[e.ResourceType]++
					switch e.ResourceType {
					case "auth_subject":
						require.Equal(t, subjectID, *e.ResourceNumericID)
						require.Equal(t, actorID, e.OwnerUserID.String())
						require.Equal(t, home, e.TargetOrganizationID.String())
					case "notification_rule":
						require.NotEqual(t, f.nr[0], e.ResourceUUID.String())
					}
				}
				require.Equal(t, map[string]int{"notification_rule": 2, "auth_subject": 1, "user_status_contact_setting": 1}, counts)
				var related []audit.RelatedExplicitEvent
				require.NoError(t, json.Unmarshal([]byte(relatedRaw), &related))
				require.Empty(t, related, "the earlier NR operation belongs to a different transaction")
				require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND root_owner_user_id=$2 AND actor_id=$2 AND record_kind='success_witness'`, f.nr[0], actorID))
				require.Zero(t, serviceManagementCount(t, h, "user_contact_methods", f.cm[0]))
				require.Zero(t, serviceManagementCount(t, h, "user_notification_rules", f.nr[0]))
				before := cmnrAuditRows(t, h)
				require.NotContains(t, before, "SYNTHETIC_")
				require.NotContains(t, before, "@example.invalid")
				// Delete the live owner/actor after the event. Historical snapshots and
				// related effects must remain byte-identical without live-resource FKs.
				_, err = db.Exec(`DELETE FROM users WHERE id=$1`, cmnrUser("alice"))
				require.NoError(t, err)
				require.Equal(t, before, cmnrAuditRows(t, h))
			})
		}
	}
}

func TestCMNRDeleteAuditPlatformAttributionAndMixedTransaction(t *testing.T) {
	for _, home := range []string{"ORG_MEMBER", "ORG_ADMIN", "DEFAULT"} {
		t.Run(home, func(t *testing.T) {
			h := cmnrPlatformHarness(t, "ORG_MEMBER")
			f := cmnrSeed(t, h)
			db := h.App().DB()
			if home == "DEFAULT" {
				_, err := db.Exec(`UPDATE user_organization_assignments SET effective_organization_id=$2,effective_organization_classification='DEFAULT',effective_normal_organization_id=NULL,organization_role='NONE',mapping_outcome='ZERO',matched_count=0 WHERE user_id=$1`, harness.DefaultGraphQLAdminUserID, organization.DefaultOrganizationID)
				require.NoError(t, err)
			} else {
				_, err := db.Exec(`UPDATE user_organization_assignments SET organization_role=$2 WHERE user_id=$1`, harness.DefaultGraphQLAdminUserID, home)
				require.NoError(t, err)
			}
			ep, svc := uuid.NewString(), uuid.NewString()
			_, err := db.Exec(`INSERT INTO escalation_policies(id,name,organization_id) VALUES($1,'SD2 policy',$2)`, ep, harness.SmokeOrganizationID)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO services(id,name,escalation_policy_id,organization_id) VALUES($1,'SD2 service',$2,$3)`, svc, ep, harness.SmokeOrganizationID)
			require.NoError(t, err)
			q := fmt.Sprintf(`mutation{deleteAll(input:[{type:contactMethod,id:%q},{type:notificationRule,id:%q},{type:contactMethod,id:%q},{type:service,id:%q}])}`, f.cm[3], f.nr[1], f.cm[0], svc)
			actorID := harness.DefaultGraphQLAdminUserID
			before := cmnrSnapshot(t, db)
			r := h.GraphQLQueryUserT(t, actorID, q)
			require.NotEmpty(t, r.Errors)
			require.Equal(t, "DELETION_UNAVAILABLE", r.Errors[0].Extensions.Code)
			require.Equal(t, before, cmnrSnapshot(t, db))
			require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
			require.Zero(t, sd1Count(t, h, "committed"))
			require.Equal(t, 1, serviceManagementCount(t, h, "services", svc))

			for _, operation := range []struct {
				mutation, preview string
				ids               []string
			}{
				{"contactMethod", "CONTACT_METHOD", []string{f.cm[3], f.cm[0]}},
				{"notificationRule", "NOTIFICATION_RULE", []string{f.nr[1]}},
				{"service", "SERVICE", []string{svc}},
			} {
				q := nativeConfirmedQuery(t, h, actorID, operation.preview, operation.ids, nativeDelete(operation.mutation, operation.ids...))
				r = h.GraphQLQueryUserT(t, actorID, q)
				require.Empty(t, r.Errors)
			}
			require.Empty(t, r.Errors)
			require.Equal(t, 3, cmnrAuditCount(t, h, "success_witness"))
			var actors, attempts, requests, executions int
			require.NoError(t, db.QueryRow(`SELECT count(DISTINCT actor_id),count(DISTINCT attempt_id),count(DISTINCT request_id),count(DISTINCT execution_id) FROM user_cmnr_delete_audit_events WHERE root_type='contact_method' AND record_kind='success_witness'`).Scan(&actors, &attempts, &requests, &executions))
			require.Equal(t, []int{1, 1, 1, 1}, []int{actors, attempts, requests, executions})
			require.Equal(t, 1, sd1Count(t, h, "committed"))
			require.Zero(t, serviceManagementCount(t, h, "services", svc))
			var actor, actorHome, owner, target, role string
			require.NoError(t, db.QueryRow(`SELECT actor_id,home_organization_id,root_owner_user_id,target_organization_id,organization_role FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`, f.cm[3]).Scan(&actor, &actorHome, &owner, &target, &role))
			require.Equal(t, harness.DefaultGraphQLAdminUserID, actor)
			require.Equal(t, cmnrUser("bob"), owner)
			require.Equal(t, cmnrUser("org-b"), target)
			if home == "DEFAULT" {
				require.Equal(t, organization.DefaultOrganizationID, actorHome)
				require.Equal(t, "NONE", role)
			} else {
				require.Equal(t, harness.SmokeOrganizationID, actorHome)
				require.Equal(t, home, role)
			}
		})
	}
}

func TestCMNRDeleteAuditRollbackFailureAndMissingSchema(t *testing.T) {
	for _, mode := range []string{"audit", "all_audit", "schema", "rejected", "retry", "later_group"} {
		t.Run(mode, func(t *testing.T) {
			h := cmnrHarness(t, true, "ORG_MEMBER")
			h.IgnoreErrorsWith("cmnr.delete audit persistence unavailable")
			h.IgnoreErrorsWith("deleteAll transaction failed")
			f := cmnrSeed(t, h)
			db := h.App().DB()
			before := cmnrSnapshot(t, db)
			switch mode {
			case "audit", "all_audit":
				condition := "NEW.record_kind='success_witness'"
				if mode == "all_audit" {
					condition = "true"
				}
				_, err := db.Exec(`CREATE FUNCTION sd2_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF ` + condition + ` THEN RAISE EXCEPTION 'SYNTHETIC_AUDIT_SECRET'; END IF; RETURN NEW; END $$; CREATE TRIGGER sd2_fault BEFORE INSERT ON user_cmnr_delete_audit_events FOR EACH ROW EXECUTE FUNCTION sd2_fault()`)
				require.NoError(t, err)
			case "schema":
				_, err := db.Exec(`ALTER TABLE user_cmnr_delete_audit_events RENAME TO sd2_absent`)
				require.NoError(t, err)
			case "rejected":
				_, err := db.Exec(`CREATE FUNCTION sd2_reject() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='SYNTHETIC_COMMIT_SECRET'; END $$; CREATE CONSTRAINT TRIGGER sd2_reject AFTER DELETE ON user_contact_methods DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sd2_reject()`)
				require.NoError(t, err)
				t.Cleanup(func() { _, err := db.Exec(`DROP TRIGGER sd2_reject ON user_contact_methods`); require.NoError(t, err) })
			case "retry":
				_, err := db.Exec(`CREATE SEQUENCE sd2_retry; CREATE FUNCTION sd2_retry() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF nextval('sd2_retry')<=2 THEN RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='SYNTHETIC_RETRY_SECRET'; END IF; RETURN OLD; END $$; CREATE TRIGGER sd2_retry BEFORE DELETE ON user_contact_methods FOR EACH ROW EXECUTE FUNCTION sd2_retry()`)
				require.NoError(t, err)
			}
			q := cmnrAuditQuery(f.cm[0], f.nr[0])
			if mode == "later_group" {
				q = fmt.Sprintf(`mutation{deleteAll(input:[{type:contactMethod,id:%q},{type:notificationRule,id:%q},{type:userSession,id:"not-a-uuid"}])}`, f.cm[0], f.nr[0])
			}
			r := h.GraphQLQueryUserT(t, cmnrUser("alice"), q)
			require.NotContains(t, fmt.Sprint(r), "SYNTHETIC_")
			if len(r.Errors) > 0 {
				t.Log("expected safe rejection:", r.Errors[0].Message)
			}
			if mode == "retry" {
				require.Empty(t, r.Errors)
				require.Equal(t, 2, cmnrAuditCount(t, h, "success_witness"))
				var attempts, executions, requests int
				require.NoError(t, db.QueryRow(`SELECT count(DISTINCT attempt_id),count(DISTINCT execution_id),count(DISTINCT request_id) FROM user_cmnr_delete_audit_events`).Scan(&attempts, &executions, &requests))
				require.Equal(t, []int{3, 1, 1}, []int{attempts, executions, requests})
			} else {
				require.NotEmpty(t, r.Errors)
				require.Equal(t, before, cmnrSnapshot(t, db))
				if mode != "schema" {
					require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
					if mode != "all_audit" {
						require.Greater(t, cmnrAuditCount(t, h, "attempt_observation"), 0)
					}
				}
			}
			if mode != "schema" {
				require.NotContains(t, cmnrAuditRows(t, h), "SYNTHETIC_")
			}
		})
	}
}

func TestCMNRDeleteAuditLateExplicitCascade(t *testing.T) {
	h := cmnrPlatformHarness(t, "ORG_MEMBER")
	f := cmnrSeed(t, h)
	db := h.App().DB()
	late := uuid.NewString()
	human := cmnrPlatformHuman(t, h, harness.DefaultGraphQLAdminUserID)
	stores, err := newCMNRAuditStores(t, h)
	require.NoError(t, err)
	app := &graphqlapp.App{DB: db, CMStore: stores.cm, NRStore: stores.nr}
	mixed := []assignment.RawTarget{{Type: assignment.TargetTypeNotificationRule, ID: late}, {Type: assignment.TargetTypeContactMethod, ID: f.cm[0]}}
	before := cmnrSnapshot(t, db)
	ok, err := app.Mutation().DeleteAll(human, mixed, nil)
	smokeDeletionCode(t, err, ds.DeletionUnavailable)
	require.False(t, ok)
	require.Equal(t, before, cmnrSnapshot(t, db))
	require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
	input := mixed[1:]
	confirmation := smokePlanConfirmation(t, h, sd3System(), input)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT id FROM user_contact_methods WHERE id=$1 FOR UPDATE`, f.cm[0])
	require.NoError(t, err)
	// CM closure collection uses NOWAIT. It must not reach the old cascade
	// while a writer owns the CM, nor falsely report a successful deletion.
	ok, err = app.Mutation().DeleteAll(sd3System(), input, confirmation)
	require.Error(t, err)
	require.False(t, ok)
	require.Equal(t, before, cmnrSnapshot(t, db))
	require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
	_, err = tx.Exec(`INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes) VALUES($1,$2,$3,8)`, late, cmnrUser("alice"), f.cm[0])
	require.NoError(t, err)
	// Same-owner Subject is required by the current CM-only profile.
	_, err = tx.Exec(`INSERT INTO auth_subjects(provider_id,subject_id,user_id,cm_id) VALUES('sd2-concurrent','SYNTHETIC_CONCURRENT_SUBJECT',$1,$2)`, cmnrUser("alice"), f.cm[0])
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, cmnrUser("alice"), f.cm[0])
	require.NoError(t, err)
	versions := statusVersions(t, tx, cmnrUser("alice"), f.cm[0])
	_, err = tx.Exec(`UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`, cmnrUser("alice"), cmnrUser("org-b"))
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	owner, home := cmnrUser("alice"), cmnrUser("org-b")
	committed := statusVersions(t, db, owner, f.cm[0])
	versions.requireMembershipChange(t, committed)
	var subject int64
	require.NoError(t, db.QueryRow(`SELECT id FROM auth_subjects WHERE cm_id=$1 AND user_id=$2`, f.cm[0], owner).Scan(&subject))
	freshRows := cmnrSnapshot(t, db)
	require.Contains(t, freshRows, "NR:"+late)
	requireIntact := func() {
		t.Helper()
		require.Equal(t, freshRows, cmnrSnapshot(t, db))
		require.Equal(t, committed, statusVersions(t, db, owner, f.cm[0]))
		require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM auth_subjects s
			JOIN user_organization_assignments a ON a.user_id=s.user_id
			WHERE s.id=$1 AND s.user_id=$2 AND s.cm_id=$3 AND a.effective_organization_id=$4`, subject, owner, f.cm[0], home))
		require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
	}
	requireIntact()
	ok, err = app.Mutation().DeleteAll(sd3System(), input, confirmation)
	smokeDeletionCode(t, err, ds.DeletionDependencyChanged)
	require.False(t, ok)
	requireIntact()

	// Fail at commit, after the actual cascade and success insert. The sequence
	// survives rollback and proves the fault ran for this complete closure.
	fresh := smokePlanConfirmation(t, h, sd3System(), input)
	require.NotEqual(t, confirmation.ExpectedImpactVersion, fresh.ExpectedImpactVersion)
	sd8Exec(t, h, `CREATE SEQUENCE late_commit_hits;
		CREATE FUNCTION reject_late_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF jsonb_array_length(NEW.effects)=4 AND NOT EXISTS (SELECT FROM user_contact_methods WHERE id=NEW.root_id) THEN
				PERFORM nextval('late_commit_hits');
				RAISE EXCEPTION 'reject synthetic commit' USING ERRCODE='23514';
			END IF;
			RETURN NULL;
		END $$;
		CREATE CONSTRAINT TRIGGER reject_late_commit AFTER INSERT ON user_cmnr_delete_audit_events
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.record_kind='success_witness')
		EXECUTE FUNCTION reject_late_commit()`)
	ok, err = app.Mutation().DeleteAll(sd3System(), input, fresh)
	require.Error(t, err)
	require.False(t, ok)
	require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT last_value FROM late_commit_hits WHERE is_called`))
	requireIntact()
	sd8Exec(t, h, `DROP TRIGGER reject_late_commit ON user_cmnr_delete_audit_events`)
	// A distinct, newly previewed request is now executable. The late NR is
	// exactly one implicit effect, never an explicit root or a duplicate.
	smokeDeleteFencesWriter(t, h, app, input, "user_contact_methods", f.cm[0])
	require.Equal(t, 1, cmnrAuditCount(t, h, "success_witness"))
	require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness' AND provenance='EXPLICIT' AND deletion_mechanism='explicit_sql' AND request_id IS NOT NULL AND execution_id IS NOT NULL AND attempt_id IS NOT NULL`, f.cm[0]))
	require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`, late))
	require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_cmnr_delete_audit_events a CROSS JOIN LATERAL jsonb_array_elements(a.effects) e WHERE a.root_id=$1 AND a.record_kind='success_witness' AND e->>'resource_uuid'=$2 AND e->>'provenance'='IMPLICIT_FK_CASCADE'`, f.cm[0], late))
	var target string
	var effects int
	require.NoError(t, db.QueryRow(`SELECT target_organization_id,jsonb_array_length(effects) FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`, f.cm[0]).Scan(&target, &effects))
	require.Equal(t, cmnrUser("org-b"), target)
	require.Equal(t, 4, effects, "two NRs, same-owner Subject and status setting")
	require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_notification_rules WHERE contact_method_id=$1`, f.cm[0]))
	require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM auth_subjects WHERE id=$1`, subject))
	// The FK clearing the status setting and the success witness must commit together.
	var raw []byte
	require.NoError(t, db.QueryRow(`SELECT e.effects FROM user_cmnr_delete_audit_events e
		JOIN users u ON u.id=e.root_owner_user_id AND u.xmin=e.xmin
		WHERE e.root_id=$1 AND e.record_kind='success_witness' AND u.id=$2
		AND u.alert_status_log_contact_method_id IS NULL AND u.personal_key_authority_version=$3
		AND u.membership_response_version=$4`, f.cm[0], owner, committed.key, committed.membership).Scan(&raw))
	var closure []audit.Effect
	require.NoError(t, json.Unmarshal(raw, &closure))
	var identities []string
	for _, e := range closure {
		require.Equal(t, owner, e.OwnerUserID.String())
		require.Equal(t, audit.NullableID(uuid.MustParse(home)), e.TargetOrganizationID)
		switch e.ResourceType {
		case audit.NotificationRule:
			require.Equal(t, "IMPLICIT_FK_CASCADE", e.Provenance)
			require.NotNil(t, e.ResourceUUID)
			identities = append(identities, e.ResourceUUID.String())
		case "auth_subject":
			require.Equal(t, &subject, e.ResourceNumericID)
			identities = append(identities, "auth_subject")
			require.Equal(t, "IMPLICIT_FK_CASCADE", e.Provenance)
		case "user_status_contact_setting":
			require.Equal(t, audit.NullableID(uuid.MustParse(owner)), e.ResourceUUID)
			identities = append(identities, "status")
			require.Equal(t, "IMPLICIT_FK_SET_NULL", e.Provenance)
		default:
			t.Fatalf("unexpected effect %s", e.ResourceType)
		}
	}
	require.ElementsMatch(t, []string{f.nr[0], late, "auth_subject", "status"}, identities)
	require.NotContains(t, cmnrAuditRows(t, h), "SYNTHETIC_CONCURRENT_SUBJECT")
}

func TestCMNRDeleteAuditMixedFailureAtomicity(t *testing.T) {
	for _, table := range []string{"service_delete_audit_events", "user_cmnr_delete_audit_events"} {
		t.Run(table, func(t *testing.T) {
			h := cmnrPlatformHarness(t, "ORG_MEMBER")
			h.IgnoreErrorsWith("deleteAll transaction failed")
			f := cmnrSeed(t, h)
			db := h.App().DB()
			before := cmnrSnapshot(t, db)
			ep, svc := uuid.NewString(), uuid.NewString()
			_, err := db.Exec(`INSERT INTO escalation_policies(id,name,organization_id) VALUES($1,'SD2 mixed policy',$2)`, ep, harness.SmokeOrganizationID)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO services(id,name,escalation_policy_id,organization_id) VALUES($1,'SD2 mixed service',$2,$3)`, svc, ep, harness.SmokeOrganizationID)
			require.NoError(t, err)
			when := "NEW.outcome='committed'"
			if table == "user_cmnr_delete_audit_events" {
				when = "NEW.record_kind='success_witness'"
			}
			_, err = db.Exec(`CREATE SEQUENCE sd2_audit_visits;
CREATE FUNCTION sd2_mixed_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF nextval('sd2_audit_visits')=2 THEN RAISE EXCEPTION 'SYNTHETIC_MIXED_SECRET'; END IF;
RETURN NEW; END $$; CREATE TRIGGER sd2_mixed_fault BEFORE INSERT ON ` + table + ` FOR EACH ROW WHEN(` + when + `) EXECUTE FUNCTION sd2_mixed_fault()`)
			require.NoError(t, err)
			q := fmt.Sprintf(`mutation{deleteAll(input:[{type:service,id:%q},{type:contactMethod,id:%q},{type:notificationRule,id:%q}])}`, svc, f.cm[0], f.nr[0])
			r := h.GraphQLQueryUserT(t, harness.DefaultGraphQLAdminUserID, q)
			require.NotEmpty(t, r.Errors)
			require.Equal(t, "DELETION_UNAVAILABLE", r.Errors[0].Extensions.Code)
			require.Equal(t, before, cmnrSnapshot(t, db))
			require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
			require.Zero(t, sd1Count(t, h, "committed"))
			require.Zero(t, sd8Scalar(t, h, `SELECT is_called::int FROM sd2_audit_visits`))
			require.Equal(t, 1, serviceManagementCount(t, h, "services", svc))

			kind, preview, ids := "contactMethod", "CONTACT_METHOD", []string{f.cm[0], f.cm[3]}
			if table == "service_delete_audit_events" {
				second := uuid.NewString()
				sd8Exec(t, h, `INSERT INTO services(id,name,escalation_policy_id,organization_id) VALUES($1,'SD2 second service',$2,$3)`, second, ep, harness.SmokeOrganizationID)
				kind, preview, ids = "service", "SERVICE", []string{svc, second}
			}
			actor := harness.DefaultGraphQLAdminUserID
			q = nativeConfirmedQuery(t, h, actor, preview, ids, nativeDelete(kind, ids...))
			var observed func()
			if kind == "service" {
				observed = h.ExpectBackendError("service.delete transaction failed")
			}
			r = h.GraphQLQueryUserT(t, actor, q)
			if observed != nil {
				observed()
			}
			require.NotEmpty(t, r.Errors)
			require.EqualValues(t, 2, sd8Scalar(t, h, `SELECT last_value FROM sd2_audit_visits`))
			require.Equal(t, before, cmnrSnapshot(t, db))
			require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
			require.Zero(t, sd1Count(t, h, "committed"))
			if kind == "service" {
				for _, id := range ids {
					require.Equal(t, 1, serviceManagementCount(t, h, "services", id))
				}
			}
			require.EqualValues(t, 2, sd8Scalar(t, h, `SELECT count(*) FROM `+table+` WHERE reason_code='audit_write_failed'`))
			require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(DISTINCT ROW(attempt_id,request_id)) FROM `+table+` WHERE reason_code='audit_write_failed'`))
			require.NotContains(t, cmnrAuditRows(t, h)+sd1Rows(t, h), "SYNTHETIC_MIXED_SECRET")
		})
	}
}

func TestCMNRDeleteAuditStoreOwnershipAndNoop(t *testing.T) {
	h := cmnrHarness(t, true, "ORG_MEMBER")
	f := cmnrSeed(t, h)
	db := h.App().DB()
	stores, err := newCMNRAuditStores(t, h)
	require.NoError(t, err)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = stores.cm.DeleteForAuditTx(cmnrHuman(t, h, "alice"), tx, f.cm[0], f.cm[0], uuid.NewString())
	smokeDeletionCode(t, err, ds.DeletionUnavailable)
	require.NoError(t, tx.Rollback())
	require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
	require.Equal(t, 1, serviceManagementCount(t, h, "user_contact_methods", f.cm[0]))
	for _, ids := range [][]string{nil, {uuid.NewString()}, {f.cm[0], f.cm[0]}} {
		query := nativeDelete("contactMethod", ids...)
		if len(ids) == 2 {
			query = nativeConfirmedQuery(t, h, cmnrUser("alice"), "CONTACT_METHOD", ids[:1], query)
		}
		r := h.GraphQLQueryUserT(t, cmnrUser("alice"), query)
		require.Empty(t, r.Errors)
	}
	require.Equal(t, 1, cmnrAuditCount(t, h, "success_witness"))
	q := strings.Repeat(fmt.Sprintf(`{type:contactMethod,id:%q},`, f.cm[1]), 51)
	r := h.GraphQLQueryUserT(t, cmnrUser("alice"), `mutation{deleteAll(input:[`+q+`])}`)
	require.NotEmpty(t, r.Errors)
	require.Equal(t, 1, serviceManagementCount(t, h, "user_contact_methods", f.cm[1]))
}

// These constructors use the production Stores, with no backend/interface mock.
type cmnrAuditStores struct {
	cm *contactmethod.Store
	nr *notificationrule.Store
}

func newCMNRAuditStores(t *testing.T, h *harness.Harness) (cmnrAuditStores, error) {
	t.Helper()
	return cmnrAuditStores{h.App().ContactMethodStore, h.App().NotificationRuleStore}, nil
}

func TestCMNRDeleteAuditCapacityFailsClosed(t *testing.T) {
	h := cmnrHarness(t, true, "ORG_MEMBER")
	h.IgnoreErrorsWith("deleteAll transaction failed")
	f := cmnrSeed(t, h)
	db := h.App().DB()
	_, err := db.Exec(`INSERT INTO auth_subjects(provider_id,subject_id,user_id,cm_id) SELECT 'sd2-capacity',g::text,$1,$2 FROM generate_series(1,$3) g`, cmnrUser("alice"), f.cm[0], audit.MaxEffects+1)
	require.NoError(t, err)
	r := h.GraphQLQueryUserT(t, cmnrUser("alice"), fmt.Sprintf(`mutation{deleteAll(input:[{type:contactMethod,id:%q}])}`, f.cm[0]))
	require.NotEmpty(t, r.Errors)
	var roots, subjects int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM user_contact_methods WHERE id=$1`, f.cm[0]).Scan(&roots))
	require.Equal(t, 1, roots)
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM auth_subjects WHERE cm_id=$1`, f.cm[0]).Scan(&subjects))
	require.Equal(t, audit.MaxEffects+1, subjects)
	require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
	var reason string
	require.NoError(t, db.QueryRow(`SELECT reason_code FROM user_cmnr_delete_audit_events`).Scan(&reason))
	require.Equal(t, "audit_write_failed", reason)
	// Bring the total to exactly MaxEffects (one NR plus MaxEffects-1
	// Subjects), then prove complete serialization and atomic persistence.
	_, err = db.Exec(`DELETE FROM auth_subjects WHERE id IN (SELECT id FROM auth_subjects WHERE cm_id=$1 ORDER BY id LIMIT 2)`, f.cm[0])
	require.NoError(t, err)
	r = h.GraphQLQueryUserT(t, cmnrUser("alice"), fmt.Sprintf(`mutation{deleteAll(input:[{type:contactMethod,id:%q}])}`, f.cm[0]))
	require.Empty(t, r.Errors)
	var effects, bytes int
	require.NoError(t, db.QueryRow(`SELECT jsonb_array_length(effects),octet_length(effects::text) FROM user_cmnr_delete_audit_events WHERE record_kind='success_witness'`).Scan(&effects, &bytes))
	require.Equal(t, audit.MaxEffects, effects)
	require.Less(t, bytes, audit.MaxJSONBytes)
	t.Log("complete boundary witness effects/JSONB text bytes", effects, bytes)
}

// CONTRACT ADAPTATION / FAULT COVERAGE RESTORATION: preserve unsupported
// selectors and missing Guard as refusals; exercise independent lawful roots.
func TestCMNRDeleteAuditUserFirstSystemAndSuppressedDelete(t *testing.T) {
	for _, mode := range []string{"UserFirst", "SystemUnknownOrg", "Suppressed"} {
		t.Run(mode, func(t *testing.T) {
			h := cmnrPlatformHarness(t, "ORG_MEMBER")
			f := cmnrSeed(t, h)
			db := h.App().DB()
			app := sd7App(h)
			switch mode {
			case "UserFirst":
				before, audits := smokeUserBusinessState(t, h), smokeDeletionSuccesses(t, h)
				q := fmt.Sprintf(`mutation{deleteAll(input:[{type:contactMethod,id:%q},{type:notificationRule,id:%q},{type:user,id:%q}])}`, f.cm[3], f.nr[3], cmnrUser("bob"))
				r := h.GraphQLQueryUserT(t, harness.DefaultGraphQLAdminUserID, q)
				require.NotEmpty(t, r.Errors)
				require.Equal(t, before, smokeUserBusinessState(t, h))
				require.Equal(t, audits, smokeDeletionSuccesses(t, h))
				// A separate User transaction owns its CM/NR cascade; it cannot
				// assert the old mixed Root ordering or shared witness identity.
				u := smokeOwnedUser(t, h)
				cm, nr := sd8CMNR(t, h, u)
				ok, err := smokeDeleteAll(t, h, app, sd3System(), []assignment.RawTarget{{Type: assignment.TargetTypeUser, ID: u}})
				require.NoError(t, err)
				require.True(t, ok)
				require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_contact_methods WHERE id=$1`, cm))
				require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_notification_rules WHERE id=$1`, nr))
				require.EqualValues(t, 2, sd8Scalar(t, h, `SELECT count(*) FROM user_delete_audit_effects f JOIN user_delete_audit_events e USING(event_id) WHERE e.root_id=$1 AND e.record_kind='success_witness' AND f.resource_key=ANY($2)`, u, []string{cm, nr}))
				require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
				t.Log("NOT REACHABLE: mixed User-first; separate legal User cascade and B2 identities verified")
			case "SystemUnknownOrg":
				sd8Exec(t, h, `DELETE FROM user_organization_assignments WHERE user_id=$1`, cmnrUser("alice"))
				before, audits := cmnrSnapshot(t, db), smokeDeletionSuccesses(t, h)
				input := []assignment.RawTarget{{Type: assignment.TargetTypeContactMethod, ID: f.cm[0]}}
				_, err := smokeDeletionPreview(t, h, sd3System(), input)
				smokeDeletionCode(t, err, ds.DeletionUnavailable)
				ok, err := app.Mutation().DeleteAll(sd3System(), input, nil)
				smokeDeletionCode(t, err, ds.DeletionUnavailable)
				require.False(t, ok)
				require.Equal(t, before, cmnrSnapshot(t, db))
				require.Equal(t, audits, smokeDeletionSuccesses(t, h))
				// FIXTURE REPAIR: a distinct System target has authoritative scope.
				u := smokeOwnedUser(t, h)
				cm, nr := sd8CMNR(t, h, u)
				ok, err = smokeDeleteAll(t, h, app, sd3System(), []assignment.RawTarget{{Type: assignment.TargetTypeContactMethod, ID: cm}})
				require.NoError(t, err)
				require.True(t, ok)
				require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness' AND actor_kind='internal_system' AND actor_id IS NULL AND home_organization_id IS NULL AND target_organization_id=$2 AND target_org_resolution='known_normal'`, cm, harness.SmokeOrganizationID))
				var effects []audit.Effect
				var raw string
				require.NoError(t, db.QueryRow(`SELECT effects::text FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`, cm).Scan(&raw))
				require.NoError(t, json.Unmarshal([]byte(raw), &effects))
				require.Len(t, effects, 1)
				require.Equal(t, nr, effects[0].ResourceUUID.String())
				require.Equal(t, "IMPLICIT_FK_CASCADE", effects[0].Provenance)
			case "Suppressed":
				sd8Exec(t, h, `CREATE SEQUENCE sd2_suppress_hits; CREATE FUNCTION sd2_suppress() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('sd2_suppress_hits'); RETURN NULL; END $$; CREATE TRIGGER sd2_suppress BEFORE DELETE ON user_contact_methods FOR EACH ROW EXECUTE FUNCTION sd2_suppress()`)
				defer sd8Exec(t, h, `DROP TRIGGER sd2_suppress ON user_contact_methods; DROP FUNCTION sd2_suppress(); DROP SEQUENCE sd2_suppress_hits`)
				before, audits := cmnrSnapshot(t, db), smokeDeletionSuccesses(t, h)
				tx, err := db.BeginTx(t.Context(), nil)
				require.NoError(t, err)
				_, err = h.App().ContactMethodStore.DeleteForAuditTx(cmnrHuman(t, h, "alice"), tx, f.cm[0])
				smokeDeletionCode(t, err, ds.DeletionUnavailable)
				require.NoError(t, tx.Rollback())
				require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM sd2_suppress_hits WHERE is_called`), "no Guard means no DELETE trigger")
				input := []assignment.RawTarget{{Type: assignment.TargetTypeContactMethod, ID: f.cm[0]}}
				confirmation, err := smokeDeletionConfirmation(t, h, cmnrHuman(t, h, "alice"), input)
				require.NoError(t, err)
				ok, err := app.Mutation().DeleteAll(cmnrHuman(t, h, "alice"), input, confirmation)
				require.NoError(t, err)
				require.True(t, ok) // no actual DELETE: successful no-op, never a success witness
				require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT last_value FROM sd2_suppress_hits WHERE is_called`), "real Guard-admitted suppressed DELETE reached")
				require.Equal(t, before, cmnrSnapshot(t, db))
				require.Equal(t, audits, smokeDeletionSuccesses(t, h))
				t.Log("FAULT COVERAGE RESTORATION: legal CM Guard reached suppression, no false success; unguarded Store refused before DML")
			}
			// NEW LEGAL EQUIVALENT COVERAGE: Human NR-only and CM-only are
			// independently authorized. Only the CM operation cascades its NR.
			if mode == "UserFirst" {
				ctx := cmnrHuman(t, h, "alice")
				for _, target := range []assignment.RawTarget{{Type: assignment.TargetTypeNotificationRule, ID: f.nr[1]}, {Type: assignment.TargetTypeContactMethod, ID: f.cm[0]}} {
					ok, err := smokeDeleteAll(t, h, app, ctx, []assignment.RawTarget{target})
					require.NoError(t, err)
					require.True(t, ok)
				}
				require.Equal(t, 2, cmnrAuditCount(t, h, "success_witness"))
				require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_contact_methods WHERE id=$1`, f.cm[1]))
			}
		})
	}
}

func TestCMNRDeleteAuditControlledAcknowledgementsOverPostgres(t *testing.T) {
	t.Run("mixed_root_rejected_before_fault", func(t *testing.T) {
		h := cmnrHarness(t, true, "ORG_MEMBER")
		f := cmnrSeed(t, h)
		ctx := cmnrHuman(t, h, "alice")
		app := &graphqlapp.App{DB: h.App().DB(), PreviewSigner: h.App().SessionKeyring, CMStore: h.App().ContactMethodStore, NRStore: h.App().NotificationRuleStore}
		before, audits := cmnrSnapshot(t, h.App().DB()), safetySmokeSuccessState(t, h)
		_, err := app.Query().DeletionPreview(ctx, graphql2.DeletionPlanInput{Operation: graphql2.DeletionOperationDeleteResources, Targets: []graphql2.DeletionResourceInput{{Type: graphql2.DeletionTargetTypeContactMethod, ID: f.cm[0]}, {Type: graphql2.DeletionTargetTypeNotificationRule, ID: f.nr[0]}}}, nil, nil)
		smokeDeletionCode(t, err, ds.DeletionUnavailable)
		ok, err := app.Mutation().DeleteAll(ctx, []assignment.RawTarget{{Type: assignment.TargetTypeContactMethod, ID: f.cm[0]}, {Type: assignment.TargetTypeNotificationRule, ID: f.nr[0]}}, nil)
		smokeDeletionCode(t, err, ds.DeletionUnavailable)
		require.False(t, ok)
		require.Equal(t, before, cmnrSnapshot(t, h.App().DB()))
		require.Equal(t, audits, safetySmokeSuccessState(t, h))
		t.Log("real mixed CM+NR Preview and Mutation refuse; this negative control is not an ACK fault PASS")
	})
	for _, root := range []string{"CM", "NR"} {
		for _, mode := range []string{"commit_then_error", "rollback_then_error", "completion_unknown", "begin_failed"} {
			t.Run(root+"/"+mode, func(t *testing.T) {
				h := cmnrHarness(t, true, "ORG_MEMBER")
				f := cmnrSeed(t, h)
				db := h.App().DB()
				ctx, cancel := context.WithTimeout(cmnrHuman(t, h, "alice"), 20*time.Second)
				defer cancel()
				id, typ, rootType := f.cm[0], assignment.TargetTypeContactMethod, audit.ContactMethod
				if root == "NR" {
					id, typ, rootType = f.nr[0], assignment.TargetTypeNotificationRule, audit.NotificationRule
				}
				input := []assignment.RawTarget{{Type: typ, ID: id}}
				confirmation, err := smokeDeletionConfirmation(t, h, ctx, input)
				require.NoError(t, err)
				before := cmnrSnapshot(t, db)
				auditBefore := safetySmokeSuccessState(t, h)
				sd8Exec(t, h, `CREATE SEQUENCE safety_cmnr_hits;CREATE FUNCTION safety_cmnr_probe() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('safety_cmnr_hits'); RETURN NEW; END $$;CREATE TRIGGER safety_cmnr_probe BEFORE INSERT ON user_cmnr_delete_audit_events FOR EACH ROW WHEN (NEW.record_kind='success_witness') EXECUTE FUNCTION safety_cmnr_probe()`)
				var name string
				require.NoError(t, db.QueryRow(`SELECT current_database()`).Scan(&name))
				cfg, err := harness.ConnConfig(name)
				require.NoError(t, err)
				observer := &safetySmokeNativeConnector{base: stdlib.GetConnector(*cfg)}
				connector := &serviceAuditFaultConnector{base: observer, mode: mode}
				controlled := sql.OpenDB(connector)
				controlled.SetMaxOpenConns(1)
				defer controlled.Close()
				app := &graphqlapp.App{DB: controlled, CMStore: h.App().ContactMethodStore, NRStore: h.App().NotificationRuleStore}
				ok, err := app.Mutation().DeleteAll(ctx, input, confirmation)
				require.Error(t, err)
				require.False(t, ok)
				require.NotContains(t, err.Error(), "SYNTHETIC_")
				require.EqualValues(t, 2, connector.begins.Load(), "one business admission plus one observation, no automatic business replay")
				native := observer.snapshot()
				require.NotEmpty(t, native)
				counts := map[string]int{}
				for _, e := range native {
					require.True(t, e.Succeeded, "actual native transaction operation")
					require.Positive(t, e.PID)
					counts[e.Operation]++
				}
				expected := map[string]int{"begin": 2, "commit": 2}
				hits := int64(1)
				if mode == "rollback_then_error" {
					expected = map[string]int{"begin": 2, "rollback": 1, "commit": 1}
				}
				if mode == "begin_failed" {
					expected = map[string]int{"begin": 1, "commit": 1}
					hits = 0
				}
				require.Equal(t, expected, counts)
				require.Equal(t, hits, sd8Scalar(t, h, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM safety_cmnr_hits`), "nontransactional witness-append proof survives Rollback")
				committed := mode == "commit_then_error" || mode == "completion_unknown"
				if committed {
					require.Equal(t, cmnrWithout(before, f, root, []string{id}), cmnrSnapshot(t, db))
					require.Equal(t, 1, cmnrAuditCount(t, h, "success_witness"))
					var owner, org, actualRoot, provenance string
					var effects, related []byte
					require.NoError(t, db.QueryRow(`SELECT root_owner_user_id,target_organization_id,root_type,provenance,effects,related_explicit_events FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`, id).Scan(&owner, &org, &actualRoot, &provenance, &effects, &related))
					require.Equal(t, cmnrUser("alice"), owner)
					require.Equal(t, harness.SmokeOrganizationID, org)
					require.Equal(t, rootType, actualRoot)
					require.Equal(t, "EXPLICIT", provenance)
					require.JSONEq(t, `[]`, string(related))
					var actual []audit.Effect
					require.NoError(t, json.Unmarshal(effects, &actual))
					if root == "CM" {
						require.Len(t, actual, 1)
						require.Equal(t, audit.NotificationRule, actual[0].ResourceType)
						require.Equal(t, uuid.MustParse(f.nr[0]), *actual[0].ResourceUUID)
						require.Equal(t, "IMPLICIT_FK_CASCADE", actual[0].Provenance)
						require.Equal(t, uuid.MustParse(cmnrUser("alice")), actual[0].OwnerUserID)
						require.Equal(t, uuid.MustParse(harness.SmokeOrganizationID), *actual[0].TargetOrganizationID)
					} else {
						require.Empty(t, actual)
					}
				} else {
					require.Equal(t, before, cmnrSnapshot(t, db), "business rows and identities rolled back together")
					require.Equal(t, auditBefore, safetySmokeSuccessState(t, h))
				}
				require.Equal(t, 1, cmnrAuditCount(t, h, "attempt_observation"))
				var outcome string
				require.NoError(t, db.QueryRow(`SELECT outcome FROM user_cmnr_delete_audit_events WHERE record_kind='attempt_observation'`).Scan(&outcome))
				if mode == "begin_failed" {
					require.Equal(t, "tx_failed", outcome)
				} else {
					require.Equal(t, "commit_unknown", outcome)
				}
				require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(DISTINCT attempt_id) FROM user_cmnr_delete_audit_events`))
				require.NotContains(t, cmnrAuditRows(t, h), "SYNTHETIC_")
				require.Zero(t, controlled.Stats().InUse, "database/sql released all task connections")
				for _, e := range native {
					require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM pg_stat_activity WHERE pid=$1 AND xact_start IS NOT NULL`, e.PID), "native backend has no transaction left")
				}
				t.Logf("root=%s mode=%s native=%+v; success_append_hits=%d durable_success=%t Begin=2 no business replay; pool InUse=0; native backends have no open transaction", root, mode, native, hits, committed)
			})
		}
	}
}

func TestCMNRDeleteAuditWitnessVisibility(t *testing.T) {
	h := cmnrHarness(t, true, "ORG_MEMBER")
	f := cmnrSeed(t, h)
	db := h.App().DB()
	human := cmnrHuman(t, h, "alice")
	input := []assignment.RawTarget{{Type: assignment.TargetTypeContactMethod, ID: f.cm[0]}}
	confirmation, err := smokeDeletionConfirmation(t, h, human, input)
	require.NoError(t, err)
	before := cmnrSnapshot(t, db)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	blocker, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		if err := blocker.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("blocker transaction cleanup failed")
		}
	}()
	var pid int
	require.NoError(t, blocker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	_, err = blocker.ExecContext(ctx, `LOCK TABLE user_cmnr_delete_audit_events IN SHARE MODE`)
	require.NoError(t, err)
	app := &graphqlapp.App{DB: db, CMStore: h.App().ContactMethodStore, NRStore: h.App().NotificationRuleStore}
	done := make(chan error, 1)
	go func() {
		_, err := app.Mutation().DeleteAll(human, input, confirmation)
		done <- err
	}()
	waited := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		err = db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%INSERT INTO user_cmnr_delete_audit_events%'`, pid).Scan(&n)
		if err != nil || n > 0 {
			waited = n > 0
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.Equal(t, before, cmnrSnapshot(t, db), "business and cascade remain invisible at Audit INSERT wait")
	var roots, witnesses int
	readErr := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM user_contact_methods WHERE id=$1),(SELECT count(*) FROM user_cmnr_delete_audit_events)`, f.cm[0]).Scan(&roots, &witnesses)
	releaseErr := blocker.Rollback()
	workerErr := <-done
	require.True(t, waited, "observe real PG wait at audit INSERT")
	require.NoError(t, readErr)
	require.Equal(t, 1, roots)
	require.Zero(t, witnesses)
	require.NoError(t, releaseErr)
	require.NoError(t, workerErr)
	require.Equal(t, 1, cmnrAuditCount(t, h, "success_witness"))
	require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_contact_methods WHERE id=$1`, f.cm[0]))
	require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_notification_rules WHERE id=$1`, f.nr[0]))
	t.Log("FAULT COVERAGE RESTORATION: exact real PostgreSQL Audit INSERT BARRIER observed; business/NR cascade and witness visible only after Commit")
}
