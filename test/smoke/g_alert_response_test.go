package smoke

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/engine"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/timeutil"
)

func TestGAlertStageAndContactResponseVersions(t *testing.T) {
	sql := multiAckSQL + `
		UPDATE escalation_policies SET repeat = 1 WHERE id = {{uuid "eid"}};
		UPDATE escalation_policy_steps SET delay = 15 WHERE id = {{uuid "esid"}};
		DELETE FROM user_notification_rules WHERE user_id = {{uuid "u2"}} OR delay_minutes <> 0;
	`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()
	d1 := h.Twilio(t).Device(h.Phone("1"))
	first := d1.ExpectSMS("testing")
	db := h.App().DB()
	var initial, repeated uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT stage_entry_id FROM escalation_policy_state WHERE alert_id=198`).Scan(&initial))

	h.FastForward(16 * time.Minute)
	next := d1.ExpectSMS("testing")
	require.NoError(t, db.QueryRow(`SELECT stage_entry_id FROM escalation_policy_state WHERE alert_id=198`).Scan(&repeated))
	require.NotEqual(t, initial, repeated)
	require.NotEqual(t, notificationReply(t, first, 1), notificationReply(t, next, 1))
	first.ThenReply(notificationReply(t, first, 1)).ThenExpect("No alerts changed")
	multiAckStatus(t, h, 198, "triggered")

	var prior, restored uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT contact_response_version FROM user_contact_methods WHERE id=$1`, h.UUID("c1")).Scan(&prior))
	_, err := db.Exec(`UPDATE user_contact_methods SET disabled=true WHERE id=$1`, h.UUID("c1"))
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE user_contact_methods SET disabled=false WHERE id=$1`, h.UUID("c1"))
	require.NoError(t, err)
	require.NoError(t, db.QueryRow(`SELECT contact_response_version FROM user_contact_methods WHERE id=$1`, h.UUID("c1")).Scan(&restored))
	require.NotEqual(t, prior, restored)
	next.ThenReply(notificationReply(t, next, 1)).ThenExpect("Response unavailable")
	multiAckStatus(t, h, 198, "triggered")
	h.FastForward(2 * time.Minute)
	restoredNotice := d1.ExpectSMS("testing")
	require.NotEqual(t, notificationReply(t, next, 1), notificationReply(t, restoredNotice, 1))
	restoredNotice.ThenReply(notificationReply(t, restoredNotice, 1)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, 198, "active")
}

func TestGAlertConcurrentNotificationResponse(t *testing.T) {
	h := harness.NewHarness(t, multiAckSQL, "")
	defer h.Close()
	sms := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("testing")
	h.Twilio(t).Device(h.Phone("2")).ExpectSMS("testing")
	reference := notificationReference.FindStringSubmatch(sms.Body())
	require.Len(t, reference, 2)
	request := notification.Response{
		Provider: twilio.DestTypeTwilioSMS, Account: h.Config().Twilio.AccountSID,
		Recipient: h.Phone("1"), Route: sms.From(), Reference: reference[1],
		Action: notification.ResultAcknowledge,
	}
	ctx, cancel := context.WithTimeout(h.Config().Context(t.Context()), 10*time.Second)
	defer cancel()
	start := make(chan struct{})
	var responses [4]notification.ResponseOutcome
	var errs [4]error
	var wg sync.WaitGroup
	for i := range responses {
		wg.Go(func() {
			<-start
			responses[i], errs[i] = h.App().Engine.Receive(ctx, request)
		})
	}
	close(start)
	wg.Wait()
	t.Run("four_responses_one_ack", func(t *testing.T) {
		require.Len(t, responses, 4)
		for i, response := range responses {
			require.NoError(t, errs[i])
			require.Equal(t, notification.ResponseOutcome{Applied: 1, Total: 1}, response)
		}
		multiAckStatus(t, h, 198, "active")
		var count int
		require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM alert_logs WHERE alert_id=198 AND event='acknowledged'`).Scan(&count))
		require.Equal(t, 1, count)
	})
}

func TestGAlertScheduleHandoffRetainsResponse(t *testing.T) {
	fixture := multiAckSQL + `
		DELETE FROM alerts WHERE id = 198;
		DELETE FROM user_notification_rules WHERE delay_minutes <> 0;
		DELETE FROM escalation_policy_actions;
		UPDATE escalation_policy_steps SET delay = 180, multi_ack = false;
		INSERT INTO schedules(id, name, time_zone, organization_id)
		VALUES ({{uuid "schedule"}}, 'Shift handoff', 'Etc/UTC', {{smokeOrganizationID}});
		INSERT INTO schedule_rules(schedule_id, tgt_user_id, start_time, end_time)
		VALUES ({{uuid "schedule"}}, {{uuid "u1"}}, '00:00:00', '12:00:00'),
		       ({{uuid "schedule"}}, {{uuid "u2"}}, '12:00:00', '00:00:00');
		INSERT INTO escalation_policy_actions(escalation_policy_step_id, schedule_id)
		VALUES ({{uuid "esid"}}, {{uuid "schedule"}});
	`
	h := harness.NewHarness(t, fixture, "")
	defer h.Close()
	h.FastForwardToTime(timeutil.NewClock(11, 0), "Etc/UTC")
	h.Trigger()
	onCall := func(user string) {
		t.Helper()
		users, err := h.App().OnCallStore.OnCallUsersBySchedule(staffingContext(t), h.UUID("schedule"))
		require.NoError(t, err)
		require.Len(t, users, 1)
		require.Equal(t, h.UUID(user), users[0].ID)
	}
	onCall("u1")
	a := h.CreateAlert(h.UUID("sid"), "handoff")
	first := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("handoff", "to ack")
	var original, current uuid.UUID
	db := h.App().DB()
	require.NoError(t, db.QueryRow(`SELECT stage_entry_id FROM escalation_policy_state WHERE alert_id=$1`, a.ID()).Scan(&original))
	h.FastForward(65 * time.Minute)
	h.Trigger()
	onCall("u2")
	require.NoError(t, db.QueryRow(`SELECT stage_entry_id FROM escalation_policy_state WHERE alert_id=$1`, a.ID()).Scan(&current))
	require.Equal(t, original, current)
	first.ThenReply(notificationReply(t, first, 1)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, a.ID(), "active")
}

func TestGAlertDeliveryReceiptOrder(t *testing.T) {
	fixture := multiAckSQL + `
		DELETE FROM user_notification_rules WHERE user_id={{uuid "u2"}} OR delay_minutes <> 0;
	`
	h := harness.NewHarness(t, fixture, "")
	defer h.Close()
	sms := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("testing")
	var notificationID, attemptID uuid.UUID
	var acceptedAt time.Time
	db := h.App().DB()
	require.Eventually(t, func() bool {
		err := db.QueryRow(`
			SELECT n.id, d.id, n.first_accepted_at FROM logical_alert_notifications n
			JOIN alert_notification_delivery_attempts d ON d.notification_id = n.id
			WHERE d.status = 'accepted' AND n.first_accepted_at IS NOT NULL`).Scan(&notificationID, &attemptID, &acceptedAt)
		return err == nil
	}, 5*time.Second, 25*time.Millisecond)

	ctx := h.Config().Context(t.Context())
	reordered := notification.DeliveryReceipt{
		Provider: twilio.DestTypeTwilioSMS, Account: h.Config().Twilio.AccountSID,
		Recipient: h.Phone("1"), Route: sms.From(), AttemptID: attemptID,
		ExternalID: sms.(interface{ ID() string }).ID(), State: notification.StateFailedPerm,
	}
	// Replay an earlier failed delivery result after the real simulated
	// provider acceptance. Neither it nor duplicate acceptance may create
	// another delivery event or invalidate response authority.
	require.NoError(t, h.App().Engine.ConfirmDelivery(ctx, reordered))
	reordered.State = notification.StateSent
	require.NoError(t, h.App().Engine.ConfirmDelivery(ctx, reordered))
	require.NoError(t, h.App().Engine.ConfirmDelivery(ctx, reordered))
	var state string
	var after time.Time
	var events int
	require.NoError(t, db.QueryRow(`
		SELECT d.status, n.first_accepted_at,
		(SELECT count(*) FROM alert_logs WHERE alert_id=198 AND event='notification_sent')
		FROM logical_alert_notifications n JOIN alert_notification_delivery_attempts d ON d.notification_id=n.id
		WHERE n.id=$1 AND d.id=$2`, notificationID, attemptID).Scan(&state, &after, &events))
	require.Equal(t, acceptedAt, after)
	require.Equal(t, "accepted", state)
	require.Equal(t, 1, events)
	sms.ThenReply(notificationReply(t, sms, 1)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, 198, "active")
}

func TestGAlertNotificationResponseCommitUnknown(t *testing.T) {
	for _, mode := range []string{"commit_then_error", "rollback_then_error"} {
		t.Run(mode, func(t *testing.T) {
			h := harness.NewHarness(t, multiAckSQL, "")
			defer h.Close()
			tw := h.Twilio(t)
			sms := tw.Device(h.Phone("1")).ExpectSMS("testing")
			tw.Device(h.Phone("2")).ExpectSMS("testing")
			reference := notificationReference.FindStringSubmatch(sms.Body())
			require.Len(t, reference, 2)

			a := h.App()
			var database string
			require.NoError(t, a.DB().QueryRow(`SELECT current_database()`).Scan(&database))
			cfg, err := harness.ConnConfig(database)
			require.NoError(t, err)
			connector := &serviceAuditFaultConnector{base: stdlib.GetConnector(*cfg), mode: mode}
			db := sql.OpenDB(connector)
			defer db.Close()
			ctx := h.Config().Context(t.Context())
			alertLogs, err := alertlog.NewStore(ctx, db, a.DestRegistry)
			require.NoError(t, err)
			alerts, err := alert.NewStore(ctx, db, alertLogs)
			require.NoError(t, err)
			workers := river.NewWorkers()
			poolConfig, err := pgxpool.ParseConfig("postgresql:///postgres")
			require.NoError(t, err)
			poolConfig.ConnConfig = cfg
			pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
			require.NoError(t, err)
			defer pool.Close()
			riverClient, err := river.NewClient(riverpgxv5.New(pool), &river.Config{
				Workers: workers, Queues: map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 1}},
			})
			require.NoError(t, err)
			processor, err := engine.NewEngine(ctx, db, &engine.Config{
				AlertLogStore: alertLogs, AlertStore: alerts, ConfigSource: a.ConfigStore,
				DestRegistry: a.DestRegistry, River: riverClient, RiverDBSQL: a.RiverDBSQL,
				RiverWorkers: workers, Logger: a.Logger,
			})
			require.NoError(t, err)
			defer func() { require.NoError(t, processor.Shutdown(ctx)) }()
			connector.begins.Store(0)

			request := notification.Response{
				Provider: twilio.DestTypeTwilioSMS, Account: h.Config().Twilio.AccountSID,
				Recipient: h.Phone("1"), Route: sms.From(), Reference: reference[1],
				Action: notification.ResultAcknowledge,
			}
			want := notification.ResponseOutcome{Applied: 1, Total: 1}
			first, err := processor.Receive(ctx, request)
			if mode == "commit_then_error" {
				require.NoError(t, err)
				require.Equal(t, want, first)
				multiAckStatus(t, h, 198, "active")
			} else {
				require.ErrorIs(t, err, productaudit.ErrCommitUnknown)
				multiAckStatus(t, h, 198, "triggered")
			}
			require.EqualValues(t, 1, connector.begins.Load())
			second, err := processor.Receive(ctx, request)
			require.NoError(t, err)
			require.Equal(t, want, second)
			multiAckStatus(t, h, 198, "active")
			multiAckLogUsers(t, h, 198, h.UUID("u1"))
			var results, audits int
			require.NoError(t, a.DB().QueryRow(`SELECT
				(SELECT count(*) FROM alert_notification_response_results WHERE alert_id=198 AND action='acknowledge'),
				(SELECT count(*) FROM product_audit_events WHERE target_sequence_id=198 AND operation='notification_response.apply')`).Scan(&results, &audits))
			require.Equal(t, [2]int{1, 1}, [2]int{results, audits})
		})
	}
}

func TestGAlertRepeatNine(t *testing.T) {
	sql := multiAckSQL + `
		UPDATE escalation_policies SET repeat = 9 WHERE id = {{uuid "eid"}};
		UPDATE escalation_policy_steps SET delay = 1 WHERE id = {{uuid "esid"}};
		DELETE FROM user_notification_rules WHERE user_id IN ({{uuid "u1"}},{{uuid "u2"}});
	`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	seen := make(map[uuid.UUID]bool)
	for expected := range 10 {
		h.Trigger()
		var stage uuid.UUID
		var loopCount int
		require.NoError(t, h.App().DB().QueryRow(`
			SELECT stage_entry_id, loop_count FROM escalation_policy_state WHERE alert_id=198`).Scan(&stage, &loopCount))
		require.Equal(t, expected, loopCount)
		require.NotEqual(t, uuid.Nil, stage)
		require.False(t, seen[stage])
		seen[stage] = true
		h.FastForward(61 * time.Second)
	}
	h.Trigger()
	var count, loopCount int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM alert_logs WHERE alert_id=198 AND event='escalated'`).Scan(&count))
	require.Equal(t, 10, count)
	require.NoError(t, h.App().DB().QueryRow(`SELECT loop_count FROM escalation_policy_state WHERE alert_id=198`).Scan(&loopCount))
	require.Equal(t, 9, loopCount)
}

func TestGAlertRoleChangeRetainsResponse(t *testing.T) {
	h := harness.NewHarness(t, multiAckSQL, "")
	defer h.Close()
	tw := h.Twilio(t)
	sent := tw.Device(h.Phone("1")).ExpectSMS("testing")
	tw.Device(h.Phone("2")).ExpectSMS("testing")
	user, cm := h.UUID("u1"), h.UUID("c1")
	sd8Exec(t, h, `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, user, cm)
	before := statusVersions(t, h.App().DB(), user, cm)
	sd8Exec(t, h, `UPDATE user_organization_assignments SET organization_role=
		CASE WHEN organization_role='ORG_ADMIN' THEN 'ORG_MEMBER'::ms_oncall_user_organization_role
		ELSE 'ORG_ADMIN'::ms_oncall_user_organization_role END WHERE user_id=$1`, user)
	after := statusVersions(t, h.App().DB(), user, cm)
	require.Equal(t, assignmentVersions{before.key + 1, before.membership, before.contact}, after)
	sent.ThenReply(notificationReply(t, sent, 1)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, 198, "active")
}

func TestGAlertNotificationTransferRecovery(t *testing.T) {
	fixture := multiAckSQL + `
		INSERT INTO organizations(id, classification, display_name, canonical_name)
		VALUES({{uuid "foreign"}}, 'NORMAL', 'Other organization', 'transfer-fixture.normal');
		INSERT INTO normal_organizations(organization_id, organization_classification, corporate_mapping_key, iana_time_zone)
		VALUES({{uuid "foreign"}}, 'NORMAL', 'transfer:fixture', 'Etc/UTC');
		DELETE FROM escalation_policy_actions WHERE user_id = {{uuid "u2"}};
		DELETE FROM user_notification_rules WHERE delay_minutes <> 0;
		UPDATE escalation_policy_steps SET delay = 9 WHERE id = {{uuid "esid"}};
	`
	h := harness.NewHarness(t, fixture, "")
	defer h.Close()
	tw := h.Twilio(t)
	d1, d2 := tw.Device(h.Phone("1")), tw.Device(h.Phone("2"))
	old := d1.ExpectSMS("testing")
	db := h.App().DB()
	sd8Exec(t, h, `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, h.UUID("u1"), h.UUID("c1"))
	initial := statusVersions(t, db, h.UUID("u1"), h.UUID("c1"))
	var stage, before uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT stage_entry_id FROM escalation_policy_state WHERE alert_id=198`).Scan(&stage))
	require.NoError(t, db.QueryRow(`SELECT membership_response_version FROM users WHERE id=$1`, h.UUID("u1")).Scan(&before))

	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`DELETE FROM escalation_policy_actions WHERE user_id = $1`, h.UUID("u1"))
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE user_organization_assignments SET effective_organization_id = $2, effective_normal_organization_id = $2 WHERE user_id=$1`, h.UUID("u1"), h.UUID("foreign"))
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO escalation_policy_actions(escalation_policy_step_id,user_id) VALUES($1,$2)`, h.UUID("esid"), h.UUID("u2"))
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	moved := statusVersions(t, db, h.UUID("u1"), h.UUID("c1"))
	initial.requireMembershipChange(t, moved)

	h.FastForward(2 * time.Minute)
	replacement := d2.ExpectSMS("testing")
	multiAckStatus(t, h, 198, "triggered")
	var current uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT stage_entry_id FROM escalation_policy_state WHERE alert_id=198`).Scan(&current))
	require.Equal(t, stage, current)
	_, err = db.Exec(`UPDATE user_organization_assignments SET effective_organization_id=$2, effective_normal_organization_id=$2 WHERE user_id=$1`, h.UUID("u1"), harness.SmokeOrganizationID)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow(`SELECT membership_response_version FROM users WHERE id=$1`, h.UUID("u1")).Scan(&current))
	require.NotEqual(t, before, current)
	moved.requireMembershipChange(t, statusVersions(t, db, h.UUID("u1"), h.UUID("c1")))
	old.ThenReply(notificationReply(t, old, 1)).ThenExpect("Response unavailable")
	multiAckStatus(t, h, 198, "triggered")
	replacement.ThenReply(notificationReply(t, replacement, 1)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, 198, "active")
	h.FastForward(2 * time.Minute)
	h.Trigger()
	tw.WaitAndAssert()
}

func TestGAlertFirstRuleRecovery(t *testing.T) {
	fixture := multiAckSQL + `
		DELETE FROM escalation_policy_actions WHERE user_id={{uuid "u2"}};
		DELETE FROM user_notification_rules;
		UPDATE escalation_policy_steps SET delay=60 WHERE id={{uuid "esid"}};
	`
	h := harness.NewHarness(t, fixture, "")
	defer h.Close()
	db := h.App().DB()
	var entry uuid.UUID
	require.Eventually(t, func() bool {
		return db.QueryRow(`SELECT stage_entry_id FROM notification_policy_cycles WHERE alert_id=198 AND last_tick IS NOT NULL`).Scan(&entry) == nil
	}, 10*time.Second, 50*time.Millisecond)
	var rule uuid.UUID
	require.NoError(t, db.QueryRow(`INSERT INTO user_notification_rules(user_id,contact_method_id,delay_minutes)
		VALUES ($1,$2,0) RETURNING id`, h.UUID("u1"), h.UUID("c1")).Scan(&rule))
	h.FastForward(2 * time.Minute)
	tw := h.Twilio(t)
	notice := tw.Device(h.Phone("1")).ExpectSMS("testing")
	var queued, current bool
	var currentEntry uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT stage_entry_id, queued_at IS NOT NULL, notification_stage_path_is_current(id)
		FROM notification_stage_paths WHERE alert_id=198 AND rule_id=$1`, rule).Scan(&currentEntry, &queued, &current))
	require.Equal(t, entry, currentEntry)
	require.True(t, queued && current)
	_, err := db.Exec(`UPDATE user_notification_rules SET delay_minutes=30 WHERE id=$1`, rule)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow(`SELECT notification_stage_path_is_current(id)
		FROM notification_stage_paths WHERE alert_id=198 AND rule_id=$1`, rule).Scan(&current))
	require.False(t, current)
	// Editing an unsent path changes dispatch eligibility. Already delivered
	// evidence remains valid until a response qualification actually changes.
	notice.ThenReply(notificationReply(t, notice, 1)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, 198, "active")
	tw.WaitAndAssert()
}

func TestGAlertSameAlertPathsRetainSingleActions(t *testing.T) {
	fixture := multiAckSQL + `
		DELETE FROM escalation_policy_actions WHERE user_id={{uuid "u2"}};
		DELETE FROM user_notification_rules WHERE user_id={{uuid "u2"}};
		INSERT INTO user_notification_rules(user_id,contact_method_id,delay_minutes)
		VALUES ({{uuid "u1"}},{{uuid "c1"}},31);
		UPDATE escalation_policy_steps SET delay=60 WHERE id={{uuid "esid"}};
		UPDATE escalation_policies SET repeat=1 WHERE id={{uuid "eid"}};
	`
	h := harness.NewHarness(t, fixture, "")
	defer h.Close()
	d := h.Twilio(t).Device(h.Phone("1"))
	d.ExpectSMS("testing")
	h.SetConfigValue("General.DisableMessageBundles", "false")
	h.FastForward(32 * time.Minute)
	first := d.ExpectSMS("testing", "to escalate")
	d.ExpectSMS("testing", "to escalate")
	db := h.App().DB()
	var singles, bundleRows int
	require.NoError(t, db.QueryRow(`SELECT count(*) FILTER(WHERE NOT n.is_bundle), count(*) FILTER(WHERE n.is_bundle)
		FROM logical_alert_notifications n JOIN logical_alert_notification_members m ON m.notification_id=n.id
		WHERE m.alert_id=198`).Scan(&singles, &bundleRows))
	require.Equal(t, [2]int{3, 0}, [2]int{singles, bundleRows})
	first.ThenReply(notificationReply(t, first, 3)).ThenExpect("Response applied to 1 of 1 notified alerts")
	d.ExpectSMS("testing")
}

func TestGAlertStaleEmailPathDoesNotSuppressHealthyDispatch(t *testing.T) {
	t.Run("bundle", func(t *testing.T) { testGAlertStaleEmailPath(t, "bundle") })
	t.Run("single", func(t *testing.T) { testGAlertStaleEmailPath(t, "single") })
	t.Run("deduplicated single", func(t *testing.T) { testGAlertStaleEmailPath(t, "deduplicated") })
}

func testGAlertStaleEmailPath(t *testing.T, mode string) {
	bundle := mode == "bundle"
	deduplicated := mode == "deduplicated"
	fixture := multiAckSQL + `
		DELETE FROM escalation_policy_actions;
		DELETE FROM user_notification_rules;
		DELETE FROM user_contact_methods WHERE id={{uuid "c1"}};
		INSERT INTO user_contact_methods(id,user_id,name,type,value,pending)
		VALUES ({{uuid "c1"}},{{uuid "u1"}},'email fixture','EMAIL',{{email "1"}},false);
		INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,
			effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
		VALUES ({{uuid "u1"}},{{smokeOrganizationID}},'NORMAL',{{smokeOrganizationID}},'ORG_MEMBER','EXACTLY_ONE',now(),'email-fixture',1);
		INSERT INTO alerts(id, service_id, summary, dedup_key)
		VALUES (199, {{uuid "sid"}}, 'Healthy email after rule edit', 'auto:2:email-path');
		INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes)
		VALUES ({{uuid "new-rule"}},{{uuid "u1"}},{{uuid "c1"}},0);
		INSERT INTO notification_stage_paths(id,alert_id,stage_entry_id,cycle_id,rule_id,user_id,
			membership_response_version,contact_method_id,contact_response_version,delay_minutes,due_at,queued_at)
		SELECT paths.id, paths.alert_id, {{uuid "stage"}}, gen_random_uuid(), paths.rule_id, u.id,
			u.membership_response_version, cm.id, cm.contact_response_version, 0, now(), now()
		FROM users u JOIN user_contact_methods cm ON cm.user_id=u.id
		CROSS JOIN (VALUES ({{uuid "stale-path"}}::uuid,198,{{uuid "deleted-rule"}}::uuid),
			({{uuid "current-path"}}::uuid,{{if .Bundle}}199{{else}}198{{end}},{{uuid "new-rule"}}::uuid)) paths(id, alert_id, rule_id)
		WHERE cm.id={{uuid "c1"}};
		{{if .Bundle}}
		INSERT INTO outgoing_messages(id,message_type,service_id,user_id,contact_method_id)
		VALUES ({{uuid "bundle"}},'alert_notification_bundle',{{uuid "sid"}},{{uuid "u1"}},{{uuid "c1"}});
		{{end}}
		INSERT INTO outgoing_messages(id,message_type,service_id,user_id,contact_method_id,alert_id,
			escalation_policy_id,last_status,status_details,stage_entry_id,notification_stage_path_id,
			membership_response_version,contact_response_version)
		SELECT msgs.id, 'alert_notification', {{uuid "sid"}}, p.user_id, p.contact_method_id, p.alert_id,
			{{uuid "eid"}}, {{if .Bundle}}'bundled', ({{uuid "bundle"}}::uuid)::text{{else}}'pending', ''{{end}}, p.stage_entry_id, p.id,
			p.membership_response_version, p.contact_response_version
		FROM notification_stage_paths p
		JOIN (VALUES ({{uuid "stale-message"}}::uuid,{{uuid "stale-path"}}::uuid),
			({{uuid "healthy-message"}}::uuid,{{uuid "current-path"}}::uuid)) msgs(id, path_id)
			ON msgs.path_id=p.id;
		{{if .Deduplicated}}
		UPDATE outgoing_messages SET last_status='bundled', status_details=({{uuid "stale-message"}}::uuid)::text
		WHERE id={{uuid "healthy-message"}};
		{{end}}
	`
	h := harness.NewHarnessWithData(t, fixture, struct{ Bundle, Deduplicated bool }{bundle, deduplicated}, "")
	defer h.Close()
	if deduplicated {
		h.SMTP().ExpectMessage(h.Email("1"), "testing")
		var current bool
		require.NoError(t, h.App().DB().QueryRow(`SELECT notification_stage_path_is_current($1)`, h.UUID("stale-path")).Scan(&current))
		require.False(t, current)
		require.Eventually(t, func() bool {
			var sent bool
			err := h.App().DB().QueryRow(`SELECT sent_at IS NOT NULL FROM outgoing_messages WHERE id=$1`, h.UUID("stale-message")).Scan(&sent)
			return err == nil && sent
		}, 5*time.Second, 20*time.Millisecond)
		h.SMTP().WaitAndAssert()
		return
	}
	summary, failure := "testing", "notification_recipient_invalid"
	if bundle {
		summary, failure = "Healthy email after rule edit", "notification_path_changed"
	}
	h.Trigger()
	h.FastForward(2 * time.Minute)
	h.Trigger()
	db := h.App().DB()
	var stale, detail string
	require.NoError(t, db.QueryRow(`SELECT last_status, status_details FROM outgoing_messages WHERE id=$1`, h.UUID("stale-message")).Scan(&stale, &detail))
	require.Equal(t, "failed", stale)
	require.Equal(t, failure, detail)
	var current, currentDetail string
	var sent bool
	for range 4 {
		require.NoError(t, db.QueryRow(`SELECT last_status, status_details, sent_at IS NOT NULL FROM outgoing_messages WHERE id=$1`,
			h.UUID("healthy-message")).Scan(&current, &currentDetail, &sent))
		if sent || current == "failed" {
			break
		}
		h.FastForward(time.Minute)
		h.Trigger()
	}
	require.Truef(t, sent, "healthy Outbox status %s (%s)", current, currentDetail)
	h.SMTP().ExpectMessage(h.Email("1"), summary)
}
