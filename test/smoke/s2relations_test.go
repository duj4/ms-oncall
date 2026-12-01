package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/test/smoke/harness"
)

func s2RelationRows(t *testing.T, h *harness.Harness, table string) string {
	t.Helper()
	return epB1Scalar(t, h, "SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]')::text FROM "+table+" r")
}

func TestS2ScheduleTargetRelationships(t *testing.T) {
	h := srB2Harness(t)
	root := h.UUID("schedule-a")
	for _, kind := range []string{"user", "rotation"} {
		t.Run(kind, func(t *testing.T) {
			same, foreign := h.UUID("rotation-a"), h.UUID("rotation-b")
			if kind == "user" {
				same, foreign = h.UUID("user-home"), h.UUID("user-other")
			}
			fields := func(parent, target, rules string) string {
				return fmt.Sprintf("scheduleID:%q,target:{type:%s,id:%q},rules:%s", parent, kind, target, rules)
			}
			mutate := func(fields string) *stepOrganizationResponse {
				return stepOrganizationQuery(t, h, "mutation{updateScheduleTarget(input:{"+fields+"})}")
			}
			require.JSONEq(t, `{"updateScheduleTarget":true}`, string(mutate(fields(root, same, "[{}]")).Data))
			column := "tgt_" + kind + "_id"
			count := func(parent, target string) string {
				return epB1Scalar(t, h, "SELECT count(*)::text FROM schedule_rules WHERE schedule_id=$1 AND "+column+"=$2", parent, target)
			}
			require.Equal(t, "1", count(root, same))
			before := s2RelationRows(t, h, "schedule_rules")
			audit := s2RelationRows(t, h, "product_audit_events")
			samePreview := stepOrganizationQuery(t, h, s2CleanupPreview("previewUpdateScheduleTarget", fields(root, same, "[]")))
			require.Empty(t, samePreview.Errors)
			require.Contains(t, string(samePreview.Data), same, "the in-scope target has an informational impact")
			foreignResult := mutate(fields(root, foreign, "[{}]"))
			require.Len(t, foreignResult.Errors, 1)
			require.Equal(t, "does not exist", foreignResult.Errors[0].Message)
			require.Equal(t, foreignResult.Errors, mutate(fields(root, h.UUID("missing"), "[{}]")).Errors)
			require.Equal(t, before, s2RelationRows(t, h, "schedule_rules"))
			require.Equal(t, audit, s2RelationRows(t, h, "product_audit_events"))

			// A historical rule can be removed through confirmed deletion.
			legacy := h.UUID("s2-legacy-rule-" + kind)
			epB1Exec(t, h, "INSERT INTO schedule_rules(id,schedule_id,"+column+") VALUES($1,$2,$3)", legacy, root, foreign)
			legacyRows := s2RelationRows(t, h, "schedule_rules")
			require.Equal(t, foreignResult.Errors, mutate(fields(root, foreign, "[{}]")).Errors)
			clear := fields(root, foreign, "[]")
			require.Equal(t, "DELETION_CONFIRMATION_REQUIRED", mutate(clear).Errors[0].Extensions["code"])
			preview := func() string {
				t.Helper()
				result := stepOrganizationQuery(t, h, s2CleanupPreview("previewUpdateScheduleTarget", clear))
				require.Empty(t, result.Errors)
				require.Contains(t, string(result.Data), legacy)
				require.NotContains(t, string(result.Data), foreign)
				return requireStaffingPreviewVersion(t, result.Data, true)
			}
			version := preview()
			require.Equal(t, legacyRows, s2RelationRows(t, h, "schedule_rules"))
			if kind == "user" {
				// The hidden endpoint's persisted state still participates in consent.
				epB1Exec(t, h, "UPDATE users SET role='admin' WHERE id=$1", foreign)
				stale := mutate(clear + staffingConfirmationFields(version))
				require.Len(t, stale.Errors, 1)
				require.Equal(t, "DELETION_DEPENDENCY_CHANGED", stale.Errors[0].Extensions["code"])
				require.Equal(t, legacyRows, s2RelationRows(t, h, "schedule_rules"))
				version = preview()
			}
			done := mutate(clear + staffingConfirmationFields(version))
			require.Empty(t, done.Errors)
			require.JSONEq(t, `{"updateScheduleTarget":true}`, string(done.Data))
			require.Equal(t, before, s2RelationRows(t, h, "schedule_rules"))
			require.Equal(t, audit, s2RelationRows(t, h, "product_audit_events"))
			require.Equal(t, "1", epB1Scalar(t, h, "SELECT count(*)::text FROM schedule_rotation_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness' AND effects::text LIKE '%'||$2||'%'", root, legacy))

			ikSetAuthority(t, h, "ORG_MEMBER", true)
			t.Cleanup(func() { ikSetAuthority(t, h, "ORG_ADMIN", false) })
			actualParent := h.UUID("schedule-b")
			paResult := mutate(fields(actualParent, foreign, "[{}]"))
			require.Empty(t, paResult.Errors)
			require.Equal(t, "1", count(actualParent, foreign))
			require.Equal(t, "1", epB1Scalar(t, h, "SELECT count(*)::text FROM product_audit_events WHERE operation='schedule_target.update' AND outcome='committed' AND target_id=$1 AND parent_id=$2 AND actor_id=$3 AND target_organization_id=$4 AND authority_role='platform_admin'", foreign, actualParent, h.UUID("user-a"), h.UUID("org-b")))
		})
	}
}

func s2CleanupPreview(operation, fields string) string {
	return fmt.Sprintf("query{preview:%s(input:{%s}){impactVersion complete canProceed requiresConfirmation removed{id} impacts{target{id} referencingResource{id} parent{id}}}}", operation, fields)
}

func TestS2HistoricalActionCleanup(t *testing.T) {
	for _, kind := range []string{"user", "schedule", "rotation"} {
		t.Run(kind, func(t *testing.T) {
			h := srB2Harness(t)
			step, target := h.UUID("step-a3"), h.UUID(kind+"-b")
			if kind == "user" {
				target = h.UUID("user-other")
			}
			id := h.UUID("historical-action")
			epB1Exec(t, h, "INSERT INTO escalation_policy_actions(id,escalation_policy_step_id,"+kind+"_id) VALUES($1,$2,$3)", id, step, target)
			before := s2RelationRows(t, h, "escalation_policy_actions")
			keep := fmt.Sprintf("id:%q,actions:[%s]", step, stepActionOrganizationTarget(kind, target))
			update := func(fields string) *stepOrganizationResponse {
				return stepOrganizationQuery(t, h, "mutation{updateEscalationPolicyStep(input:{"+fields+"})}")
			}
			denied := update(keep)
			require.Len(t, denied.Errors, 1)
			require.Equal(t, "does not exist", denied.Errors[0].Message)
			require.Equal(t, before, s2RelationRows(t, h, "escalation_policy_actions"))
			clear := fmt.Sprintf("id:%q,actions:[]", step)
			preview := stepOrganizationQuery(t, h, s2CleanupPreview("previewUpdateEscalationPolicyStep", clear))
			require.Empty(t, preview.Errors)
			require.NotContains(t, string(preview.Data), target)
			require.Contains(t, string(preview.Data), id)
			version := requireStaffingPreviewVersion(t, preview.Data, true)
			require.Equal(t, before, s2RelationRows(t, h, "escalation_policy_actions"))
			confirmed := update(clear + staffingConfirmationFields(version))
			require.Empty(t, confirmed.Errors)
			require.JSONEq(t, `{"updateEscalationPolicyStep":true}`, string(confirmed.Data))
			require.Equal(t, "0", epB1Count(t, h, "escalation_policy_actions", id))
			require.Equal(t, "1", epB1Count(t, h, "escalation_policy_steps", step))
			targetTable := map[string]string{"user": "users", "schedule": "schedules", "rotation": "rotations"}[kind]
			require.Equal(t, "1", epB1Count(t, h, targetTable, target))
			require.Equal(t, "1", epB1Scalar(t, h, "SELECT count(*)::text FROM escalation_policy_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness' AND effects::text LIKE '%'||$2||'%'", step, id))
		})
	}
}

func s2CreateOverride(t *testing.T, h *harness.Harness, user string) string {
	t.Helper()
	query := fmt.Sprintf(`mutation{createUserOverride(input:{scheduleID:%q,start:"2090-06-01T00:00:00Z",end:"2090-06-01T01:00:00Z",addUserID:%q}){id}}`, h.UUID("schedule-a"), user)
	result := stepOrganizationQuery(t, h, query)
	require.Empty(t, result.Errors)
	var data struct{ CreateUserOverride struct{ ID string } }
	require.NoError(t, json.Unmarshal(result.Data, &data))
	require.NotEmpty(t, data.CreateUserOverride.ID)
	return data.CreateUserOverride.ID
}

func s2UpdateOverride(id, target string) string {
	fields := `,end:"2090-06-01T02:00:00Z"`
	if target != "" {
		fields += fmt.Sprintf(",addUserID:%q", target)
	}
	return fmt.Sprintf("mutation{updateUserOverride(input:{id:%q%s})}", id, fields)
}

func TestS2OverrideUpdateAtomicity(t *testing.T) {
	h := srB2Harness(t)
	ikSetAuthority(t, h, "ORG_MEMBER", false)
	id := s2CreateOverride(t, h, h.UUID("user-home"))
	actor, parent := h.UUID("user-a"), h.UUID("schedule-a")
	query := s2UpdateOverride(id, actor)
	snapshot := func() string { return s2RelationRows(t, h, "user_overrides") }
	witness := func(outcome string) string {
		return epB1Scalar(t, h, `SELECT count(*)::text FROM product_audit_events
			WHERE operation='user_override.update' AND outcome=$1 AND target_id=$2
			AND parent_id=$3 AND actor_id=$4 AND target_organization_id=$5 AND organization_role='ORG_MEMBER'
			AND reason_code=CASE $1 WHEN 'tx_failed' THEN 'audit_write_failed' ELSE 'applied' END`, outcome, id, parent, actor, harness.SmokeOrganizationID)
	}
	before := snapshot()
	epB1Exec(t, h, `
		CREATE SEQUENCE s2_override_audit_visits;
		CREATE FUNCTION s2_override_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS (SELECT FROM user_overrides WHERE id=NEW.target_id AND add_user_id=NEW.actor_id) THEN
				PERFORM nextval('s2_override_audit_visits');
			END IF;
			RAISE EXCEPTION 'synthetic Override audit failure';
		END $$;
		CREATE TRIGGER s2_override_audit_fault BEFORE INSERT ON product_audit_events
			FOR EACH ROW WHEN (NEW.operation='user_override.update' AND NEW.outcome='committed')
			EXECUTE FUNCTION s2_override_audit_fault()`)
	expected := h.ExpectBackendError("product audit persistence unavailable")
	failed := stepOrganizationQuery(t, h, query)
	expected()
	require.NotEmpty(t, failed.Errors)
	require.JSONEq(t, "null", string(failed.Data))
	require.Equal(t, "true", epB1Scalar(t, h, "SELECT is_called::text FROM s2_override_audit_visits"))
	require.Equal(t, before, snapshot())
	require.Equal(t, "0", witness("committed"))
	require.Equal(t, "1", witness("tx_failed"))

	epB1Exec(t, h, "DROP TRIGGER s2_override_audit_fault ON product_audit_events")
	success := stepOrganizationQuery(t, h, query)
	require.Empty(t, success.Errors)
	require.JSONEq(t, `{"updateUserOverride":true}`, string(success.Data))
	require.Equal(t, actor, epB1Scalar(t, h, "SELECT add_user_id::text FROM user_overrides WHERE id=$1", id))
	var end time.Time
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), "SELECT end_time FROM user_overrides WHERE id=$1", id).Scan(&end))
	require.Equal(t, time.Date(2090, 6, 1, 2, 0, 0, 0, time.UTC), end.UTC())
	require.Equal(t, "1", witness("committed"))
}

func TestS2HistoricalOverrideCleanup(t *testing.T) {
	for _, mode := range []string{"foreign_add", "unassigned_remove"} {
		t.Run(mode, func(t *testing.T) {
			h := srB2Harness(t)
			ikSetAuthority(t, h, "ORG_MEMBER", false)
			actor, target, parent := h.UUID("user-a"), h.UUID("user-home"), h.UUID("schedule-a")
			id := s2CreateOverride(t, h, target)
			if mode == "unassigned_remove" {
				moved := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateUserOverride(input:{id:%q,addUserID:"",removeUserID:%q})}`, id, target))
				require.Empty(t, moved.Errors)
				epB1Exec(t, h, "DELETE FROM user_organization_assignments WHERE user_id=$1", target)
			} else {
				epB1Exec(t, h, "UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1", target, h.UUID("org-b"))
			}
			require.NotEmpty(t, stepOrganizationQuery(t, h, s2UpdateOverride(id, "")).Errors, "a time-only write cannot retain the ineligible User")
			before := sd7Before(t, h, id)
			preview, response := nativePreview(t, h, actor, "USER_OVERRIDE", []string{id}, 100, "")
			require.Empty(t, response.Errors)
			require.NotNil(t, preview)
			require.True(t, preview.Complete)
			require.True(t, preview.CanProceed)
			require.True(t, preview.RequiresConfirmation)
			require.NotContains(t, string(response.Data), target)
			require.Contains(t, string(response.Data), id)
			require.Contains(t, string(response.Data), parent)
			require.Equal(t, before, sd7Before(t, h, id))
			query := nativeWithConfirmation(nativeDelete("userOverride", id), preview.ImpactVersion)
			result := stepOrganizationQuery(t, h, query)
			require.Empty(t, result.Errors)
			require.JSONEq(t, `{"deleteAll":true}`, string(result.Data))
			require.Equal(t, "0", epB1Count(t, h, "user_overrides", id))
			require.Equal(t, "1", epB1Count(t, h, "users", target))
			require.Equal(t, "1", epB1Count(t, h, "schedules", parent))
			require.Equal(t, 1, sd7Count(t, h))
			receipt := epB1Scalar(t, h, "SELECT before_context::text FROM user_override_delete_audit_events WHERE root_id=$1 AND parent_schedule_id=$2 AND target_organization_id=$3 AND actor_id=$4 AND record_kind='success_witness'", id, parent, harness.SmokeOrganizationID, actor)
			require.Contains(t, receipt, target)
		})
	}
}

func s2PendingMutation(t *testing.T, h *harness.Harness, query string) func() stepOrganizationResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	body, err := json.Marshal(map[string]string{"query": query})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL()+"/api/graphql", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: h.GraphQLToken(h.UUID("user-a"))})
	type outcome struct {
		response stepOrganizationResponse
		status   int
		err      error
	}
	done := make(chan outcome, 1)
	go func() {
		var result outcome
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- outcome{err: err}
			return
		}
		defer resp.Body.Close()
		result.status = resp.StatusCode
		result.err = json.NewDecoder(resp.Body).Decode(&result.response)
		done <- result
	}()
	return func() stepOrganizationResponse {
		t.Helper()
		result := <-done
		require.NoError(t, result.err)
		require.Equal(t, http.StatusOK, result.status)
		return result.response
	}
}

func TestS2RelationshipAfterLockWait(t *testing.T) {
	for _, mode := range []string{"schedule_rule", "step_action", "override_update", "admitted_schedule_actor"} {
		t.Run(mode, func(t *testing.T) {
			h := srB2Harness(t)
			root, user := h.UUID("schedule-a"), h.UUID("user-home")
			table, id, query := "schedule_rules", h.UUID("s2-lock-rule"), srB2Rule(h, root, user, "[{}]")
			switch mode {
			case "step_action":
				table, id = "escalation_policy_steps", h.UUID("step-a3")
				query = fmt.Sprintf("mutation{updateEscalationPolicyStep(input:{id:%q,delayMinutes:12,actions:[%s]})}", id, stepActionOrganizationTarget("user", user))
			case "override_update":
				table, id = "user_overrides", s2CreateOverride(t, h, user)
				query = s2UpdateOverride(id, "")
			default:
				epB1Exec(t, h, "INSERT INTO schedule_rules(id,schedule_id,tgt_user_id) VALUES($1,$2,$3)", id, root, h.UUID("user-a"))
			}
			tables := []string{table, "escalation_policy_actions"}
			before := make(map[string]string)
			for _, name := range tables {
				before[name] = s2RelationRows(t, h, name)
			}
			successAuditCount := func() string {
				return epB1Scalar(t, h, "SELECT count(*)::text FROM product_audit_events WHERE outcome='committed'")
			}
			audit := successAuditCount()
			db := h.App().DB()
			tx, err := db.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			var blocker int
			require.NoError(t, tx.QueryRowContext(t.Context(), "SELECT pg_backend_pid() FROM "+table+" WHERE id=$1 FOR UPDATE", id).Scan(&blocker))
			wait := s2PendingMutation(t, h, query)
			waiter := u03WaitBlock(t, db, blocker)
			waitingSQL := epB1Scalar(t, h, "SELECT query FROM pg_stat_activity WHERE pid=$1", waiter)
			require.Contains(t, waitingSQL, table)
			require.Equal(t, audit, successAuditCount())

			if mode == "admitted_schedule_actor" {
				_, err = tx.ExecContext(t.Context(), "UPDATE user_organization_assignments SET organization_role='ORG_MEMBER' WHERE user_id=$1", h.UUID("user-a"))
			} else {
				_, err = tx.ExecContext(t.Context(), `UPDATE user_organization_assignments
					SET effective_organization_id=$2,effective_normal_organization_id=$2
					WHERE user_id=$1`, user, h.UUID("org-b"))
			}
			require.NoError(t, err)
			require.NoError(t, tx.Commit())
			result := wait()
			if mode == "admitted_schedule_actor" {
				require.Empty(t, result.Errors)
				require.JSONEq(t, `{"updateScheduleTarget":true}`, string(result.Data))
				require.Equal(t, "1", epB1Scalar(t, h, "SELECT count(*)::text FROM schedule_rules WHERE schedule_id=$1 AND tgt_user_id=$2", root, user))
				current := s2RelationRows(t, h, table)
				require.NotEmpty(t, stepOrganizationQuery(t, h, query).Errors)
				require.Equal(t, current, s2RelationRows(t, h, table))
				return
			}

			require.Len(t, result.Errors, 1)
			message := "does not exist"
			if mode == "override_update" {
				message = "user does not exist"
			}
			require.Equal(t, message, result.Errors[0].Message)
			require.JSONEq(t, "null", string(result.Data))
			for name, rows := range before {
				require.Equal(t, rows, s2RelationRows(t, h, name), name)
			}
			require.Equal(t, audit, successAuditCount())
			require.Equal(t, h.UUID("org-b"), epB1Scalar(t, h, "SELECT effective_normal_organization_id::text FROM user_organization_assignments WHERE user_id=$1", user))
			if mode == "step_action" {
				epB1Exec(t, h, "UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1", user, harness.SmokeOrganizationID)
				r := stepOrganizationQuery(t, h, query)
				require.Empty(t, r.Errors)
				require.JSONEq(t, `{"updateEscalationPolicyStep":true}`, string(r.Data))
				require.Equal(t, []string{"user:" + user}, stepActionOrganizationRows(t, h, id))
			}
		})
	}
}

func TestS2OnCallRuleRelationships(t *testing.T) {
	f := globalOrganizationFixture(t)
	h := f.h
	const mutation = `mutation($input:SetScheduleOnCallNotificationRulesInput!){setScheduleOnCallNotificationRules(input:$input)}`
	const preview = `query($input:SetScheduleOnCallNotificationRulesInput!){preview:previewSetScheduleOnCallNotificationRules(input:$input){impactVersion complete canProceed requiresConfirmation}}`
	parentA, parentB := h.UUID("sched-a"), h.UUID("sched-b")
	rule := func(id, path string) map[string]any {
		r := map[string]any{"dest": map[string]any{"type": "builtin-webhook", "args": map[string]string{"webhook_url": h.URL() + path}}}
		if id != "" {
			r["id"] = id
		}
		return r
	}
	input := func(parent string, rules ...map[string]any) map[string]any {
		return map[string]any{"scheduleID": parent, "rules": append([]map[string]any{}, rules...)}
	}
	call := func(actor, query string, in map[string]any) *stepOrganizationResponse {
		return stepOrganizationPost(t, h, map[string]any{"query": query, "variables": map[string]any{"input": in}}, f.tokens[actor], false)
	}
	snapshot := func() []string {
		return []string{
			s2RelationRows(t, h, "schedules"), s2RelationRows(t, h, "schedule_data"),
			s2RelationRows(t, h, "notification_channels"), s2RelationRows(t, h, "schedule_oncall_update_audit_events"),
		}
	}
	confirm := func(actor string, in map[string]any) {
		t.Helper()
		before := snapshot()
		r := call(actor, preview, in)
		require.Empty(t, r.Errors)
		in["confirmation"] = map[string]any{
			"expectedImpactVersion": requireStaffingPreviewVersion(t, r.Data, true),
			"acknowledgeImpacts":    true,
		}
		require.Equal(t, before, snapshot())
	}
	for _, pair := range [][2]string{{"oa", parentA}, {"ba", parentB}} {
		result := call(pair[0], mutation, input(pair[1], rule("", "/s2-first")))
		require.Empty(t, result.Errors)
		require.JSONEq(t, `{"setScheduleOnCallNotificationRules":true}`, string(result.Data))
	}
	base := snapshot()
	wrongID := call("oa", mutation, input(parentA, rule(parentB+":0", "/s2-first")))
	require.Len(t, wrongID.Errors, 1)
	require.Contains(t, wrongID.Errors[0].Message, "wrong schedule ID")
	require.Equal(t, base, snapshot())
	foreign := call("pam", mutation, input(parentB, rule(parentB+":0", "/s2-new")))
	require.Len(t, foreign.Errors, 1)
	require.Contains(t, foreign.Errors[0].Message, "ownership policy is not defined")
	require.Equal(t, base, snapshot())

	replace := input(parentA, rule(parentA+":0", "/s2-new"))
	confirm("oa", replace)
	epB1Exec(t, h, `
		CREATE SEQUENCE s2_oncall_audit_visits;
		CREATE FUNCTION s2_oncall_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS (
				SELECT FROM schedule_data d, notification_channels c
				WHERE d.schedule_id=NEW.schedule_id
					AND c.id::text=d.data #>> '{V1,OnCallNotificationRules,0,ChannelID}'
					AND c.id::text=NEW.after_rules #>> '{0,channel_id}'
					AND NOT c.id::text=NEW.before_rules #>> '{0,channel_id}'
			) THEN
				PERFORM nextval('s2_oncall_audit_visits');
			END IF;
			RAISE EXCEPTION 'synthetic OnCall audit failure';
		END $$;
		CREATE TRIGGER s2_oncall_audit_fault BEFORE INSERT ON schedule_oncall_update_audit_events
			FOR EACH ROW EXECUTE FUNCTION s2_oncall_audit_fault()`)
	expected := h.ExpectBackendError("schedule target update transaction failed")
	failed := call("oa", mutation, replace)
	expected()
	require.NotEmpty(t, failed.Errors)
	require.JSONEq(t, "null", string(failed.Data))
	require.Equal(t, "true", epB1Scalar(t, h, "SELECT is_called::text FROM s2_oncall_audit_visits"))
	require.Equal(t, base, snapshot())

	epB1Exec(t, h, "DROP TRIGGER s2_oncall_audit_fault ON schedule_oncall_update_audit_events")
	require.Empty(t, call("oa", mutation, replace).Errors)
	require.Equal(t, "1", epB1Scalar(t, h, `SELECT count(*)::text FROM schedule_oncall_update_audit_events a
		WHERE schedule_id=$1 AND actor_id=$2 AND organization_id=$3 AND effect_count>0
		AND a.after_rules #>> '{0,channel_id}'=(SELECT data #>> '{V1,OnCallNotificationRules,0,ChannelID}' FROM schedule_data WHERE schedule_id=$1)
		AND a.before_rules #>> '{0,channel_id}' <> a.after_rules #>> '{0,channel_id}'`, parentA, h.UUID("oa"), h.UUID("s2-org-a")))

	clear := input(parentB)
	confirm("pam", clear)
	channelRows := s2RelationRows(t, h, "notification_channels")
	aRows := epB1Scalar(t, h, "SELECT data::text FROM schedule_data WHERE schedule_id=$1", parentA)
	cleared := call("pam", mutation, clear)
	require.Empty(t, cleared.Errors)
	require.JSONEq(t, `{"setScheduleOnCallNotificationRules":true}`, string(cleared.Data))
	require.Equal(t, "0", epB1Scalar(t, h, "SELECT jsonb_array_length(data->'V1'->'OnCallNotificationRules')::text FROM schedule_data WHERE schedule_id=$1", parentB))
	require.Equal(t, "1", epB1Scalar(t, h, "SELECT count(*)::text FROM schedule_oncall_update_audit_events WHERE schedule_id=$1 AND actor_id=$2 AND organization_id=$3 AND effect_count=1 AND after_rules='[]'::jsonb", parentB, h.UUID("pam"), h.UUID("s2-org-b")))
	require.Equal(t, aRows, epB1Scalar(t, h, "SELECT data::text FROM schedule_data WHERE schedule_id=$1", parentA))
	require.Equal(t, channelRows, s2RelationRows(t, h, "notification_channels"))
}
