package smoke

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/config"
	"github.com/target/goalert/engine/escalationmanager"
	"github.com/target/goalert/engine/processinglock"
	"github.com/target/goalert/engine/schedulemanager"
	"github.com/target/goalert/oncall"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/test/smoke/harness"
)

func TestS3PlatformConfigReload(t *testing.T) {
	f := globalOrganizationFixture(t)
	store := f.h.App().ConfigStore
	before := store.Config().General.PublicURL
	const publicURL = "https://s3-config.example.invalid"
	ctx, cancel := context.WithTimeout(staffingContext(t), 5*time.Second)
	defer cancel()
	tx, err := f.h.App().DB().BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = store.UpdateConfigTx(ctx, tx, func(c config.Config) (config.Config, error) {
		c.General.PublicURL = publicURL
		return c, nil
	})
	require.NoError(t, err)
	require.Equal(t, before, store.Config().General.PublicURL)
	require.NoError(t, tx.Commit())
	// The actual application LISTEN worker reloads after commit. The periodic
	// fallback starts at 30 seconds; the fixture is ready before this test begins.
	require.NoError(t, t1Poll(ctx, 10*time.Millisecond, func(context.Context) (bool, error) {
		return store.Config().General.PublicURL == publicURL, nil
	}))
	human := permission.UserContext(t.Context(), f.h.UUID("om"), permission.RoleUser)
	require.Error(t, store.Reload(human))
	require.Equal(t, publicURL, store.Config().General.PublicURL)
}

func TestS3ServiceOnCallAuthority(t *testing.T) {
	f := globalOrganizationFixture(t)
	h := f.h
	s2Exec(t, f, `INSERT INTO escalation_policy_steps(id,escalation_policy_id,delay) SELECT $1,escalation_policy_id,60 FROM services WHERE id=$2`, h.UUID("s3-ep-step"), h.UUID("svc-a"))
	s2Exec(t, f, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,user_id) VALUES($1,$2)`, h.UUID("s3-ep-step"), h.UUID("aowner"))
	s2Exec(t, f, `INSERT INTO ep_step_on_call_users(ep_step_id,user_id) VALUES($1,$2)`, h.UUID("s3-ep-step"), h.UUID("aowner"))
	query := `query($id: ID!){service(id:$id){id onCallUsers{userID userName}}}`
	read := func(label string) *s2Result {
		t.Helper()
		return a12Call(t, f, label, "om", query, map[string]any{"id": h.UUID("svc-a")})
	}
	legal := read("signed-current-on-call")
	require.Empty(t, legal.Errors)
	require.Contains(t, string(legal.Data["service"]), h.UUID("aowner"))
	s2Exec(t, f, `DELETE FROM user_organization_assignments WHERE user_id=$1`, h.UUID("aowner"))
	stale := read("signed-stale-on-call")
	require.Empty(t, stale.Errors)
	require.JSONEq(t, fmt.Sprintf(`{"id":%q,"onCallUsers":[]}`, h.UUID("svc-a")), string(stale.Data["service"]))
	s2Exec(t, f, `DELETE FROM user_organization_assignments WHERE user_id=$1`, h.UUID("om"))
	before := a12BusinessSnapshot(t, f)
	denied := read("signed-missing-authority")
	authorityDenied(t, denied)
	require.Equal(t, before, a12BusinessSnapshot(t, f))
	require.Equal(t, "1", s2Scalar(t, f, `SELECT count(*)::text FROM ep_step_on_call_users WHERE ep_step_id=$1 AND end_time IS NULL`, h.UUID("s3-ep-step")))
}

func TestS3ScheduleRotationRuntime(t *testing.T) {
	h, db := t1New(t, false, false)
	h.Trigger()
	pauseStepOrganizationEngine(t, h)
	scheduleID, rotationID := h.UUID("sched-a"), h.UUID("rot-a")
	active := `SELECT count(*) FROM schedule_on_call_users WHERE schedule_id=$1 AND user_id=$2 AND end_time IS NULL`
	require.Equal(t, 1, staffingCount(t, db, active, scheduleID, h.UUID("target")))
	ctx := staffingContext(t)
	future := h.Now().Add(time.Hour)
	projected, err := h.App().OnCallStore.HistoryBySchedule(ctx, scheduleID, future, future.Add(time.Hour))
	require.NoError(t, err)
	require.Contains(t, projectedUserIDs(projected), h.UUID("target"))
	// The persisted rule can outlive a matching resource relationship. The
	// current rotation participant still qualifies for the schedule itself.
	recipientExec(t, db, `UPDATE rotations SET organization_id=$2 WHERE id=$1`, rotationID, h.UUID("org-b"))
	projected, err = h.App().OnCallStore.HistoryBySchedule(ctx, scheduleID, future, future.Add(time.Hour))
	require.NoError(t, err)
	require.NotContains(t, projectedUserIDs(projected), h.UUID("target"))
	require.Contains(t, projectedUserIDs(projected), h.UUID("control"))
	mgr, err := schedulemanager.NewDB(ctx, db)
	require.NoError(t, err)
	human := permission.UserContext(t.Context(), h.UUID("target"), permission.RoleUser)
	require.Error(t, mgr.UpdateAll(human))
	require.Equal(t, 1, staffingCount(t, db, active, scheduleID, h.UUID("target")))
	require.NoError(t, h.App().Engine.Resume(t.Context()))
	h.Trigger()
	require.Zero(t, staffingCount(t, db, active, scheduleID, h.UUID("target")))
	require.Equal(t, 1, staffingCount(t, db, active, scheduleID, h.UUID("control")))
	require.Positive(t, staffingCount(t, db, `SELECT count(*) FROM schedule_on_call_users WHERE schedule_id=$1 AND user_id=$2 AND end_time IS NOT NULL`, scheduleID, h.UUID("target")))
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM schedule_rules WHERE id=$1 AND tgt_rotation_id=$2`, h.UUID("rule-rot"), rotationID))
}

func projectedUserIDs(shifts []oncall.Shift) []string {
	ids := make([]string, 0, len(shifts))
	for _, shift := range shifts {
		ids = append(ids, shift.UserID)
	}
	return ids
}

func TestS3QueuedScheduleCurrentRoster(t *testing.T) {
	for _, relation := range []string{"affiliation", "rotation"} {
		t.Run(relation, func(t *testing.T) { testQueuedScheduleCurrentRoster(t, relation) })
	}
}

func testQueuedScheduleCurrentRoster(t *testing.T, relation string) {
	t.Helper()
	deliveries := make(chan POSTDataOnCallNotification, 2)
	harness.RequireDatabase(t)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload POSTDataOnCallNotification
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case deliveries <- payload:
		default:
			w.WriteHeader(http.StatusConflict)
		}
	}))
	t.Cleanup(sink.Close)
	h, db := t1New(t, false, false)
	h.Trigger()
	pauseStepOrganizationEngine(t, h)
	ctx := staffingContext(t)
	require.NoError(t, h.App().ConfigStore.UpdateConfig(ctx, func(c config.Config) (config.Config, error) {
		c.Webhook.Enable = true
		return c, nil
	}))
	scheduleID, channelID := h.UUID("queue-schedule"), h.UUID("queue-channel")
	recipientExec(t, db, `INSERT INTO schedules(id,organization_id,name,time_zone) VALUES($1,$2,'Synthetic queue schedule','UTC')`, scheduleID, harness.SmokeOrganizationID)
	recipientExec(t, db, `INSERT INTO schedule_rules(schedule_id,tgt_user_id) VALUES($1,$2)`, scheduleID, h.UUID("control"))
	recipientExec(t, db, `INSERT INTO schedule_rules(schedule_id,tgt_rotation_id) VALUES($1,$2)`, scheduleID, h.UUID("rot-a"))
	recipientExec(t, db, `INSERT INTO notification_channels(id,name,type,value) VALUES($1,'Synthetic queue channel','WEBHOOK',$2)`, channelID, sink.URL)
	data := fmt.Sprintf(`{"V1":{"TemporarySchedules":[],"OnCallNotificationRules":[{"ID":%q,"ChannelID":%q}]}}`, scheduleID+":0", channelID)
	recipientExec(t, db, `INSERT INTO schedule_data(schedule_id,data) VALUES($1,$2)`, scheduleID, data)
	mgr, err := schedulemanager.NewDB(ctx, db)
	require.NoError(t, err)
	require.NoError(t, mgr.UpdateAll(ctx))
	var messageID string
	t1Query(t, db, []any{&messageID}, `SELECT id FROM outgoing_messages WHERE schedule_id=$1 AND channel_id=$2 AND message_type='schedule_on_call_notification' AND last_status='pending'`, scheduleID, channelID)

	// Another manager owns the schedule processing lock for this cycle.
	// The real send worker must be safe while the read model is still stale.
	lock, err := processinglock.NewLock(ctx, db, processinglock.Config{Type: processinglock.TypeSchedule, Version: 3})
	require.NoError(t, err)
	gate, err := lock.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = gate.Rollback() }()
	switch relation {
	case "affiliation":
		recipientAssign(t, h, db, true)
	case "rotation":
		recipientExec(t, db, `UPDATE rotations SET organization_id=$2 WHERE id=$1`, h.UUID("rot-a"), h.UUID("org-b"))
	}
	stale := `SELECT count(*) FROM schedule_on_call_users WHERE schedule_id=$1 AND user_id=$2 AND end_time IS NULL`
	require.Equal(t, 1, staffingCount(t, db, stale, scheduleID, h.UUID("target")))
	require.NoError(t, h.App().Engine.Resume(t.Context()))
	h.Trigger()
	select {
	case payload := <-deliveries:
		require.Equal(t, "ScheduleOnCallUsers", payload.Type)
		require.Len(t, payload.Users, 1)
		require.Equal(t, h.UUID("control"), payload.Users[0].ID)
		require.Equal(t, "Synthetic home control", payload.Users[0].Name)
	case <-time.After(5 * time.Second):
		t.Fatal("loopback consumer did not receive the queued schedule notification")
	}
	require.Equal(t, 1, staffingCount(t, db, stale, scheduleID, h.UUID("target")), "send must have happened before materialization reconciled")
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE id=$1 AND last_status='sent'`, messageID))
	pauseStepOrganizationEngine(t, h)
	require.NoError(t, gate.Commit())
	require.NoError(t, mgr.UpdateAll(ctx))
	require.Zero(t, staffingCount(t, db, stale, scheduleID, h.UUID("target")))
}

func TestS3EscalationActionDomains(t *testing.T) {
	for _, kind := range []string{"schedule", "rotation", "schedule-rotation", "malformed-schedule"} {
		t.Run(kind, func(t *testing.T) {
			h, db := t1New(t, false, false)
			h.Trigger()
			pauseStepOrganizationEngine(t, h)
			stepID, userID := h.UUID("step-a"), h.UUID("target")
			recipientExec(t, db, `DELETE FROM escalation_policy_actions WHERE escalation_policy_step_id=$1`, stepID)
			recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,user_id) VALUES($1,$2)`, stepID, h.UUID("control"))
			switch kind {
			case "schedule", "schedule-rotation", "malformed-schedule":
				recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,schedule_id) VALUES($1,$2)`, stepID, h.UUID("sched-a"))
			case "rotation":
				recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,rotation_id) VALUES($1,$2)`, stepID, h.UUID("rot-a"))
			}
			ctx := staffingContext(t)
			mgr, err := escalationmanager.NewDB(ctx, db, h.App().AlertLogStore)
			require.NoError(t, err)
			require.NoError(t, mgr.UpdateAll(ctx))
			active := `SELECT count(*) FROM ep_step_on_call_users WHERE ep_step_id=$1 AND user_id=$2 AND end_time IS NULL`
			require.Equal(t, 1, staffingCount(t, db, active, stepID, userID))
			switch kind {
			case "schedule":
				recipientExec(t, db, `UPDATE schedules SET organization_id=$2 WHERE id=$1`, h.UUID("sched-a"), h.UUID("org-b"))
			case "rotation", "schedule-rotation", "malformed-schedule":
				recipientExec(t, db, `UPDATE rotations SET organization_id=$2 WHERE id=$1`, h.UUID("rot-a"), h.UUID("org-b"))
			}
			if kind == "malformed-schedule" {
				recipientExec(t, db, `INSERT INTO schedule_data(schedule_id,data) VALUES($1,$2) ON CONFLICT (schedule_id) DO UPDATE SET data=excluded.data`,
					h.UUID("sched-a"), `{"V1":{"TemporarySchedules":"invalid","OnCallNotificationRules":[]}}`)
			}
			require.Equal(t, 1, staffingCount(t, db, active, stepID, userID), "the prior materialization is intentionally still active")
			current, err := h.App().OnCallStore.OnCallUsersByService(ctx, h.UUID("svc-a"))
			require.NoError(t, err)
			require.Len(t, current, 1)
			require.Equal(t, h.UUID("control"), current[0].UserID)
			alertID := recipientAlert(t, h, db, "svc-a")
			require.NoError(t, mgr.UpdateAll(ctx))
			staffingContained(t, h, db, false)
			staffingNoIntent(t, h, db, alertID)
			require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM notification_policy_cycles WHERE alert_id=$1 AND user_id=$2`, alertID, h.UUID("control")))
			require.Equal(t, 2, staffingCount(t, db, `SELECT count(*) FROM escalation_policy_actions WHERE escalation_policy_step_id=$1`, stepID))
		})
	}
}

func TestS3EscalationChannelDomains(t *testing.T) {
	for _, branch := range []string{"initial", "normal", "deleted"} {
		t.Run(branch, func(t *testing.T) {
			h, db := t1New(t, false, true)
			pauseStepOrganizationEngine(t, h)
			channelID := h.UUID("ep-channel")
			recipientExec(t, db, `INSERT INTO notification_channels(id,name,dest) SELECT $1,'Synthetic escalation channel',dest FROM user_contact_methods WHERE id=$2`, channelID, h.UUID("cm-control"))
			recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,channel_id) VALUES($1,$2)`, h.UUID("step-a"), channelID)
			recipientExec(t, db, `UPDATE services SET escalation_policy_id=$1 WHERE id=$2`, h.UUID("ep-a"), h.UUID("svc-b"))
			validAlert := recipientAlert(t, h, db, "svc-a")
			invalidAlert := recipientAlert(t, h, db, "svc-b")
			for _, id := range []int{validAlert, invalidAlert} {
				switch branch {
				case "deleted":
					recipientExec(t, db, `UPDATE escalation_policy_state SET last_escalation=now()-interval '2 hours',escalation_policy_step_id=NULL,escalation_policy_step_number=0 WHERE alert_id=$1`, id)
				case "normal":
					recipientExec(t, db, `UPDATE escalation_policy_state SET last_escalation=now()-interval '2 hours',next_escalation=now()-interval '1 hour',escalation_policy_step_id=$1,escalation_policy_step_number=0,force_escalation=true WHERE alert_id=$2`, h.UUID("step-a"), id)
				}
			}
			ctx := staffingContext(t)
			mgr, err := escalationmanager.NewDB(ctx, db, h.App().AlertLogStore)
			require.NoError(t, err)
			require.NoError(t, mgr.UpdateAll(ctx))
			assertEscalationIntents(t, db, validAlert, channelID, 2, 1)
			assertEscalationIntents(t, db, invalidAlert, channelID, 0, 0)
			users, err := h.App().OnCallStore.OnCallUsersByService(ctx, h.UUID("svc-b"))
			require.NoError(t, err)
			require.Empty(t, users)
			users, err = h.App().OnCallStore.OnCallUsersByService(ctx, h.UUID("svc-a"))
			require.NoError(t, err)
			require.Len(t, users, 2)
		})
	}
}

func TestS3EscalationQueuedChannel(t *testing.T) {
	for _, mode := range []string{"alert", "bundle"} {
		t.Run(mode, func(t *testing.T) {
			deliveries := make(chan string, 4)
			harness.RequireDatabase(t)
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload struct{ ServiceID string }
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				select {
				case deliveries <- payload.ServiceID:
				default:
					w.WriteHeader(http.StatusConflict)
				}
			}))
			t.Cleanup(sink.Close)
			h, db := t1New(t, false, true)
			pauseStepOrganizationEngine(t, h)
			ctx := staffingContext(t)
			require.NoError(t, h.App().ConfigStore.UpdateConfig(ctx, func(c config.Config) (config.Config, error) {
				c.Webhook.Enable = true
				return c, nil
			}))
			channel := h.UUID("queued-ep-channel")
			recipientExec(t, db, `DELETE FROM escalation_policy_actions WHERE escalation_policy_step_id=$1`, h.UUID("step-a"))
			recipientExec(t, db, `INSERT INTO escalation_policy_steps(id,escalation_policy_id,delay) VALUES($1,$2,60)`, h.UUID("step-b"), h.UUID("ep-b"))
			recipientExec(t, db, `INSERT INTO notification_channels(id,name,type,value) VALUES($1,'Synthetic queued alert channel','WEBHOOK',$2)`, channel, sink.URL)
			recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,channel_id) VALUES($1,$3),($2,$3)`, h.UUID("step-a"), h.UUID("step-b"), channel)
			for _, svc := range []string{"svc-a", "svc-b"} {
				recipientAlert(t, h, db, svc)
				if mode == "bundle" {
					recipientExec(t, db, `INSERT INTO alerts(service_id,summary,dedup_key) VALUES($1,'Synthetic second alert','auto:1:s3-second-alert')`, h.UUID(svc))
				}
			}
			mgr, err := escalationmanager.NewDB(ctx, db, h.App().AlertLogStore)
			require.NoError(t, err)
			require.NoError(t, mgr.UpdateAll(ctx))
			queued := func(svc string) string {
				t.Helper()
				id := h.UUID("bundle-" + svc)
				service := h.UUID(svc)
				if mode == "bundle" {
					recipientExec(t, db, `INSERT INTO outgoing_messages(id,message_type,channel_id,service_id) VALUES($1,'alert_notification_bundle',$2,$3)`, id, channel, service)
					recipientExec(t, db, `UPDATE outgoing_messages SET last_status='bundled',status_details=$3 WHERE channel_id=$1 AND service_id=$2 AND message_type='alert_notification'`, channel, service, id)
					require.Equal(t, 2, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE last_status='bundled' AND status_details=$1`, id))
				} else {
					t1Query(t, db, []any{&id}, `SELECT id FROM outgoing_messages WHERE channel_id=$1 AND service_id=$2 AND last_status='pending'`, channel, service)
				}
				return id
			}
			legal, stale := queued("svc-a"), queued("svc-b")
			recipientExec(t, db, `UPDATE escalation_policies SET organization_id=$2 WHERE id=$1`, h.UUID("ep-b"), harness.SmokeOrganizationID)
			require.NoError(t, h.App().Engine.Resume(t.Context()))
			h.Trigger()
			select {
			case delivered := <-deliveries:
				require.Equal(t, h.UUID("svc-a"), delivered)
			case <-time.After(5 * time.Second):
				t.Fatal("loopback consumer did not receive the eligible alert")
			}
			require.Empty(t, deliveries)
			require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE id=$1 AND last_status='sent'`, legal))
			require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE id=$1 AND last_status='failed' AND status_details='notification_recipient_org_denied' AND next_retry_at IS NULL`, stale))
		})
	}
}

func TestS3EscalationMixedQueue(t *testing.T) {
	type notification struct{ ServiceID, Type string }
	deliveries := make(chan notification, 2)
	harness.RequireDatabase(t)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload notification
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case deliveries <- payload:
		default:
			w.WriteHeader(http.StatusConflict)
		}
	}))
	t.Cleanup(sink.Close)
	h, db := t1New(t, false, true)
	pauseStepOrganizationEngine(t, h)
	ctx := staffingContext(t)
	require.NoError(t, h.App().ConfigStore.UpdateConfig(ctx, func(c config.Config) (config.Config, error) {
		c.Webhook.Enable = true
		return c, nil
	}))
	channel, replacement, service := h.UUID("mixed-channel"), h.UUID("replacement-ep"), h.UUID("svc-a")
	recipientExec(t, db, `DELETE FROM escalation_policy_actions WHERE escalation_policy_step_id=$1`, h.UUID("step-a"))
	recipientExec(t, db, `INSERT INTO notification_channels(id,name,type,value) VALUES($1,'Synthetic mixed channel','WEBHOOK',$2)`, channel, sink.URL)
	recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,channel_id) VALUES($1,$2)`, h.UUID("step-a"), channel)
	mgr, err := escalationmanager.NewDB(ctx, db, h.App().AlertLogStore)
	require.NoError(t, err)
	alertID := recipientAlert(t, h, db, "svc-a")
	require.NoError(t, mgr.UpdateAll(ctx))
	recipientExec(t, db, `UPDATE outgoing_messages SET created_at=now()-interval '1 minute' WHERE alert_id=$1 AND channel_id=$2`, alertID, channel)
	recipientExec(t, db, `UPDATE escalation_policies SET organization_id=$2 WHERE id=$1`, h.UUID("ep-a"), h.UUID("org-b"))
	recipientExec(t, db, `INSERT INTO escalation_policies(id,name,organization_id) VALUES($1,'Synthetic valid replacement',$2)`, replacement, harness.SmokeOrganizationID)
	recipientExec(t, db, `INSERT INTO escalation_policy_steps(id,escalation_policy_id,delay) VALUES($1,$2,60)`, h.UUID("replacement-step"), replacement)
	recipientExec(t, db, `INSERT INTO escalation_policy_actions(escalation_policy_step_id,channel_id) VALUES($1,$2)`, h.UUID("replacement-step"), channel)
	recipientExec(t, db, `UPDATE services SET escalation_policy_id=$2 WHERE id=$1`, service, replacement)
	require.NoError(t, mgr.UpdateAll(ctx))
	require.Equal(t, 2, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND channel_id=$2 AND last_status='pending'`, alertID, channel))
	require.NoError(t, h.App().Engine.Resume(t.Context()))
	h.Trigger()
	h.Trigger()
	select {
	case delivered := <-deliveries:
		require.Equal(t, notification{ServiceID: service, Type: "Alert"}, delivered)
	case <-time.After(5 * time.Second):
		t.Fatal("deduplication suppressed the legitimate alert beside a stale intent")
	}
	require.Empty(t, deliveries)
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND escalation_policy_id=$2 AND last_status='sent'`, alertID, replacement))
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND escalation_policy_id=$2 AND last_status='failed' AND status_details='notification_recipient_org_denied' AND next_retry_at IS NULL`, alertID, h.UUID("ep-a")))
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM alert_status_subscriptions WHERE alert_id=$1 AND channel_id=$2`, alertID, channel))
	require.NoError(t, h.App().AlertStore.UpdateStatus(ctx, alertID, alert.StatusClosed))
	h.Trigger()
	select {
	case delivered := <-deliveries:
		require.Equal(t, notification{ServiceID: service, Type: "AlertStatus"}, delivered)
	case <-time.After(5 * time.Second):
		t.Fatal("the recovered alert did not deliver its legitimate status notification")
	}
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND channel_id=$2 AND message_type='alert_status_update' AND last_status='sent'`, alertID, channel))
}

func assertEscalationIntents(t *testing.T, db *sql.DB, id int, channelID string, cycles, channels int) {
	t.Helper()
	require.Equal(t, cycles, staffingCount(t, db, `SELECT count(*) FROM notification_policy_cycles WHERE alert_id=$1`, id))
	require.Equal(t, channels, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND channel_id=$2 AND message_type='alert_notification'`, id, channelID))
}
