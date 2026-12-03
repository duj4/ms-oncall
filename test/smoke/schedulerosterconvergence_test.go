package smoke

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/engine/escalationmanager"
	"github.com/target/goalert/engine/schedulemanager"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/test/smoke/harness"
)

func TestS3ScheduleRosterAfterRuleCleanup(t *testing.T) {
	h, db := t1New(t, false, false)
	h.Trigger()
	pauseStepOrganizationEngine(t, h)

	scheduleID, rotationID := h.UUID("sched-a"), h.UUID("rot-a")
	target, control, other := h.UUID("target"), h.UUID("control"), h.UUID("unrelated-user")
	recipientExec(t, db, `UPDATE user_organization_assignments SET organization_role='ORG_ADMIN' WHERE user_id=$1`, control)
	recipientExec(t, db, `INSERT INTO users(id,name,email,role) VALUES($1,'Synthetic unrelated user','','user')`, other)
	recipientExec(t, db, `INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
		VALUES($1,$2,'NORMAL',$2,'ORG_MEMBER','EXACTLY_ONE',now(),'s3-synthetic',1)`, other, h.UUID("org-b"))
	recipientExec(t, db, `INSERT INTO schedules(id,name,time_zone,organization_id) VALUES($1,'Synthetic unrelated schedule','UTC',$2)`, h.UUID("sched-b"), h.UUID("org-b"))
	recipientExec(t, db, `INSERT INTO schedule_rules(schedule_id,tgt_user_id) VALUES($1,$2)`, h.UUID("sched-b"), other)
	recipientExec(t, db, `INSERT INTO escalation_policy_steps(id,escalation_policy_id,delay) VALUES($1,$2,60)`, h.UUID("step-b"), h.UUID("ep-b"))
	recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,schedule_id) VALUES($1,$2)`, h.UUID("step-b"), h.UUID("sched-b"))

	historyStart := h.Now().Add(-48 * time.Hour).Truncate(time.Minute)
	historyEnd := historyStart.Add(2 * time.Hour)
	recipientExec(t, db, `INSERT INTO schedule_on_call_users(schedule_id,user_id,start_time,end_time) VALUES($1,$2,$3,$4)`, scheduleID, target, historyStart, historyEnd)
	ctx := staffingContext(t)
	schedules, err := schedulemanager.NewDB(ctx, db)
	require.NoError(t, err)
	escalations, err := escalationmanager.NewDB(ctx, db, h.App().AlertLogStore)
	require.NoError(t, err)
	require.NoError(t, schedules.UpdateAll(ctx))
	require.NoError(t, escalations.UpdateAll(ctx))

	serviceUsers := func(service string) []string {
		t.Helper()
		users, err := h.App().OnCallStore.OnCallUsersByService(staffingContext(t), h.UUID(service))
		require.NoError(t, err)
		ids := make([]string, 0, len(users))
		for _, user := range users {
			ids = append(ids, user.UserID)
		}
		return ids
	}
	require.ElementsMatch(t, []string{target, control}, serviceUsers("svc-a"), "rotation was valid before the historical relationship changed")
	require.Equal(t, []string{other}, serviceUsers("svc-b"))

	staleSchedule := `SELECT count(*) FROM schedule_on_call_users WHERE schedule_id=$1 AND user_id=$2 AND end_time IS NULL`
	staleStep := `SELECT count(*) FROM ep_step_on_call_users WHERE ep_step_id=$1 AND user_id=$2 AND end_time IS NULL`
	recipientExec(t, db, `UPDATE rotations SET organization_id=$2 WHERE id=$1`, rotationID, h.UUID("org-b"))
	require.Equal(t, 1, staffingCount(t, db, staleSchedule, scheduleID, target))
	require.Equal(t, 1, staffingCount(t, db, staleStep, h.UUID("step-a"), target))
	require.Equal(t, []string{control}, serviceUsers("svc-a"), "the historical rule still exists")

	query := func(q string) *harness.QLResponse {
		t.Helper()
		return h.GraphQLQueryUserT(t, control, q)
	}
	clear := fmt.Sprintf(`scheduleID:%q,target:{type:rotation,id:%q},rules:[]`, scheduleID, rotationID)
	preview := query(s2CleanupPreview("previewUpdateScheduleTarget", clear))
	require.Empty(t, preview.Errors)
	require.Contains(t, string(preview.Data), h.UUID("rule-rot"))
	version := requireStaffingPreviewVersion(t, preview.Data, true)
	result := query("mutation{updateScheduleTarget(input:{" + clear + staffingConfirmationFields(version) + "})}")
	require.Empty(t, result.Errors)
	require.JSONEq(t, `{"updateScheduleTarget":true}`, string(result.Data))
	require.Zero(t, staffingCount(t, db, `SELECT count(*) FROM schedule_rules WHERE id=$1`, h.UUID("rule-rot")))
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM schedule_rules WHERE id=$1`, h.UUID("rule-control")))
	t1AssertForeign(t, h, db, false)
	require.Equal(t, 1, staffingCount(t, db, staleSchedule, scheduleID, target))
	require.Equal(t, 1, staffingCount(t, db, staleStep, h.UUID("step-a"), target))

	assert.Equal(t, []string{control}, serviceUsers("svc-a"), "Service OnCall after the committed cleanup while both materializations are stale")
	assert.Equal(t, []string{other}, serviceUsers("svc-b"))
	countCycles := `SELECT count(*) FROM notification_policy_cycles WHERE alert_id=$1 AND user_id=$2`
	alertID := recipientAlert(t, h, db, "svc-a")
	normalID := recipientAlert(t, h, db, "svc-a")
	deletedID := recipientAlert(t, h, db, "svc-a")
	otherID := recipientAlert(t, h, db, "svc-b")
	recipientExec(t, db, `UPDATE escalation_policy_state
		SET last_escalation=now()-interval '2 hours',next_escalation=now()-interval '1 hour',
			escalation_policy_step_id=$1,escalation_policy_step_number=0,force_escalation=true
		WHERE alert_id=$2`, h.UUID("step-a"), normalID)
	recipientExec(t, db, `UPDATE escalation_policy_state
		SET last_escalation=now()-interval '2 hours',escalation_policy_step_id=NULL,escalation_policy_step_number=0
		WHERE alert_id=$1`, deletedID)
	require.NoError(t, escalations.UpdateAll(staffingContext(t)))
	require.Equal(t, 1, staffingCount(t, db, staleSchedule, scheduleID, target), "Cycles must be checked before Schedule Manager reconciles")
	for _, id := range []int{alertID, normalID, deletedID} {
		assert.Zero(t, staffingCount(t, db, countCycles, id, target), "stale recipient persisted in Cycle for alert %d", id)
		assert.Equal(t, 1, staffingCount(t, db, countCycles, id, control), "valid recipient missing from Cycle for alert %d", id)
	}
	require.Equal(t, 1, staffingCount(t, db, countCycles, otherID, other))

	require.NoError(t, schedules.UpdateAll(staffingContext(t)))
	require.Zero(t, staffingCount(t, db, staleSchedule, scheduleID, target))
	require.Equal(t, 1, staffingCount(t, db, staleSchedule, scheduleID, control))
	require.Equal(t, 1, staffingCount(t, db, staleSchedule, h.UUID("sched-b"), other))
	postConvergence := recipientAlert(t, h, db, "svc-a")
	require.NoError(t, escalations.UpdateAll(staffingContext(t)))
	require.Equal(t, []string{control}, serviceUsers("svc-a"))
	require.Equal(t, []string{other}, serviceUsers("svc-b"))
	require.Zero(t, staffingCount(t, db, countCycles, postConvergence, target))
	require.Equal(t, 1, staffingCount(t, db, countCycles, postConvergence, control))
	history, err := h.App().OnCallStore.HistoryBySchedule(staffingContext(t), scheduleID, historyStart.Add(-time.Minute), historyEnd.Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, history, 1)
	require.Equal(t, target, history[0].UserID)
	require.Equal(t, historyStart.Unix(), history[0].Start.Unix())
	require.Equal(t, historyEnd.Unix(), history[0].End.Unix())
	require.False(t, history[0].Truncated)
}

func TestS3ScheduleRosterAtOverrideHandoff(t *testing.T) {
	h, db := t1New(t, false, false)
	h.Trigger()
	pauseStepOrganizationEngine(t, h)
	ctx := staffingContext(t)
	var database string
	t1Query(t, db, []any{&database}, `SELECT current_database()`)
	clock, err := harness.NewMockTime(ctx, database)
	require.NoError(t, err)
	defer clock.Close()
	require.NoError(t, clock.SetSpeed(ctx, 0))

	scheduleID := h.UUID("sched-a")
	target, control := h.UUID("target"), h.UUID("control")
	ending, starting := h.UUID("ending-override-user"), h.UUID("starting-override-user")
	recipientExec(t, db, `INSERT INTO users(id,name,email,role)
		VALUES($1,'Synthetic ending override user','','user'),($2,'Synthetic starting override user','','user')`, ending, starting)
	recipientExec(t, db, `INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
		SELECT id,effective_organization_id,'NORMAL',effective_normal_organization_id,'ORG_MEMBER','EXACTLY_ONE',now(),'s3-synthetic',1
		FROM user_organization_assignments CROSS JOIN (VALUES($1::uuid),($2::uuid)) AS users(id) WHERE user_id=$3`, ending, starting, target)
	// The Harness clock is frozen. The native conflict constraint admits both
	// replacements because their intervals touch without overlapping.
	recipientExec(t, db, `INSERT INTO user_overrides(id,tgt_schedule_id,remove_user_id,add_user_id,start_time,end_time)
		VALUES ($1,$3,$4,$5,now()-interval '1 hour', now()), ($2,$3,$4,$6,now(),now()+interval '1 hour')`,
		h.UUID("ending-override"), h.UUID("starting-override"), scheduleID, target, ending, starting)

	q := gadb.New(db)
	all, err := q.SchedMgrOverrides(ctx, nil)
	require.NoError(t, err)
	selected, err := q.SchedMgrOverrides(ctx, []uuid.UUID{uuid.MustParse(scheduleID)})
	require.NoError(t, err)
	currentReplacements := func(rows []gadb.SchedMgrOverridesRow) []string {
		var replacements []string
		for _, row := range rows {
			replacements = append(replacements, row.AddUserID.UUID.String())
		}
		return replacements
	}
	assert.Equal(t, []string{starting}, currentReplacements(all), "materialization must use the starting override")
	assert.Equal(t, []string{starting}, currentReplacements(selected), "runtime validation must use the starting override")

	schedules, err := schedulemanager.NewDB(ctx, db)
	require.NoError(t, err)
	require.NoError(t, schedules.UpdateAll(ctx))
	escalations, err := escalationmanager.NewDB(ctx, db, h.App().AlertLogStore)
	require.NoError(t, err)
	alertID := recipientAlert(t, h, db, "svc-a")
	require.NoError(t, escalations.UpdateAll(ctx))

	users, err := h.App().OnCallStore.OnCallUsersByService(ctx, h.UUID("svc-a"))
	require.NoError(t, err)
	ids := make([]string, 0, len(users))
	for _, user := range users {
		ids = append(ids, user.UserID)
	}
	assert.ElementsMatch(t, []string{control, starting}, ids)
	cycle := `SELECT count(*) FROM notification_policy_cycles WHERE alert_id=$1 AND user_id=$2`
	assert.Zero(t, staffingCount(t, db, cycle, alertID, target))
	assert.Zero(t, staffingCount(t, db, cycle, alertID, ending))
	assert.Equal(t, 1, staffingCount(t, db, cycle, alertID, starting))
	assert.Equal(t, 1, staffingCount(t, db, cycle, alertID, control))
}
