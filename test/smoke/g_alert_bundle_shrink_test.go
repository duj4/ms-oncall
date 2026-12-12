package smoke

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

func TestGAlertBundleShrinkBeforeSend(t *testing.T) {
	for _, tc := range []struct {
		name, destination string
		keepOne           bool
	}{
		{"sms-single", "SMS", true},
		{"voice-single", "VOICE", true},
		{"no-members", "SMS", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keep := "'surviving alert'"
			if !tc.keepOne {
				keep = "''"
			}
			// Change eligibility exactly between the real queue bundler and
			// the real send admission, recording the pre-change alert count.
			sql := fmt.Sprintf(`
				INSERT INTO users(id, name, email, role) VALUES ({{uuid "user"}}, 'Responder', 'responder@example.invalid', 'user');
				INSERT INTO user_contact_methods(id, user_id, name, type, value, pending, enable_status_updates)
				VALUES ({{uuid "cm"}}, {{uuid "user"}}, 'Phone', '%s', {{phone "1"}}, false, %t);
				INSERT INTO user_notification_rules(user_id, contact_method_id, delay_minutes)
				VALUES ({{uuid "user"}}, {{uuid "cm"}}, 0);
				INSERT INTO escalation_policies(id, name, organization_id)
				VALUES ({{uuid "ep"}}, 'Response policy', {{smokeOrganizationID}});
				INSERT INTO escalation_policy_steps(id, escalation_policy_id, delay)
				VALUES ({{uuid "first"}}, {{uuid "ep"}}, 60), ({{uuid "second"}}, {{uuid "ep"}}, 60);
				INSERT INTO escalation_policy_actions(escalation_policy_step_id, user_id)
				VALUES ({{uuid "first"}}, {{uuid "user"}});
				INSERT INTO services(id, escalation_policy_id, name, organization_id)
				VALUES ({{uuid "svc1"}}, {{uuid "ep"}}, 'First service', {{smokeOrganizationID}}),
				       ({{uuid "svc2"}}, {{uuid "ep"}}, 'Second service', {{smokeOrganizationID}});

				CREATE TABLE shrink_dispatch_observation (id uuid PRIMARY KEY, distinct_alerts integer NOT NULL);
				CREATE FUNCTION shrink_before_send() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN
					INSERT INTO shrink_dispatch_observation
					SELECT NEW.id, count(DISTINCT alert_id) FROM outgoing_messages
					WHERE last_status = 'bundled' AND status_details = NEW.id::text
					ON CONFLICT DO NOTHING;

					UPDATE alerts SET status = 'closed' WHERE id IN (
						SELECT alert_id FROM outgoing_messages
						WHERE last_status = 'bundled' AND status_details = NEW.id::text
					) AND summary <> %s;
					RETURN NEW;
				END $$;
				CREATE TRIGGER shrink_before_send AFTER UPDATE OF last_status ON outgoing_messages
				FOR EACH ROW WHEN (NEW.message_type = 'alert_notification_bundle' AND NEW.last_status = 'sending')
				EXECUTE FUNCTION shrink_before_send();
			`, tc.destination, tc.keepOne && tc.destination == "SMS", keep)
			h := harness.NewHarness(t, sql, "")
			defer h.Close()
			h.SetConfigValue("General.DisableMessageBundles", "false")
			pauseStepOrganizationEngine(t, h)
			keepAlert := h.CreateAlert(h.UUID("svc1"), "surviving alert")
			dropAlert := h.CreateAlert(h.UUID("svc2"), "disqualified alert")
			phone := h.Twilio(t).Device(h.Phone("1"))
			db := h.App().DB()
			require.NoError(t, h.App().Engine.Resume(t.Context()))
			h.FastForward(time.Minute)
			h.Trigger()

			var id string
			var queuedCount int
			if err := db.QueryRow(`SELECT id, distinct_alerts FROM shrink_dispatch_observation`).Scan(&id, &queuedCount); err != nil {
				var queue string
				require.NoError(t, db.QueryRow(`SELECT coalesce(string_agg(
					concat_ws('/', message_type, last_status, alert_id, stage_entry_id IS NOT NULL, status_details = 'notification_recipient_invalid'),
					', '), '') FROM outgoing_messages`).Scan(&queue))
				require.NoError(t, err, "fixture did not reach bundle dispatch; message type/status/alert/stage/invalid: %s", queue)
			}
			require.Equal(t, 2, queuedCount)

			if tc.keepOne {
				if tc.destination == "SMS" {
					msg := phone.ExpectSMS("surviving alert", "to close", "to escalate")
					require.NotContains(t, msg.Body(), "disqualified alert")
					msg.ThenReply(notificationReply(t, msg, 3)).
						ThenExpect("Response applied to 1 of 1 notified alerts.")
				} else {
					call := phone.ExpectVoice("surviving alert", "escalate, press 5")
					call.ThenPress("5").ThenExpect("Response applied to 1 of 1 notified alerts.")
					call.Hangup()
				}
			}

			multiAckStatus(t, h, dropAlert.ID(), "closed")
			if !tc.keepOne {
				multiAckStatus(t, h, keepAlert.ID(), "closed")
				var status string
				var logical bool
				require.NoError(t, db.QueryRow(`
					SELECT last_status, EXISTS (SELECT FROM logical_alert_notifications WHERE id = $1)
					FROM outgoing_messages WHERE id = $1`, id).Scan(&status, &logical))
				require.Equal(t, "failed", status)
				require.False(t, logical)
				return
			}

			var memberID, count int
			var bundled bool
			require.NoError(t, db.QueryRow(`
				SELECT n.is_bundle, n.original_member_count, m.alert_id
				FROM logical_alert_notifications n JOIN logical_alert_notification_members m ON n.id = m.notification_id
				WHERE n.id = $1`, id).Scan(&bundled, &count, &memberID))
			require.False(t, bundled)
			require.Equal(t, 1, count)
			require.Equal(t, keepAlert.ID(), memberID)
			var applied, dropped int
			require.NoError(t, db.QueryRow(`
				SELECT count(*) FILTER (WHERE alert_id = $2 AND action = 'escalate' AND outcome = 'applied'),
				       count(*) FILTER (WHERE alert_id = $3)
				FROM alert_notification_response_results WHERE notification_id = $1`, id, keepAlert.ID(), dropAlert.ID()).Scan(&applied, &dropped))
			require.Equal(t, 1, applied)
			require.Zero(t, dropped)
			var escalated int
			require.NoError(t, db.QueryRow(`
				SELECT count(*) FROM alert_logs WHERE alert_id = $1 AND event = 'escalation_request'`, keepAlert.ID()).Scan(&escalated))
			require.Equal(t, 1, escalated)

			logs := h.GraphQLQuery2(`{messageLogs(input:{first:10}){nodes{id type hasAlertNotificationEvidence}}}`)
			require.Empty(t, logs.Errors)
			require.Contains(t, string(logs.Data), fmt.Sprintf(`"id":%q,"type":"Alert","hasAlertNotificationEvidence":true`, id))
			evidence := h.GraphQLQuery2(fmt.Sprintf(`{alertNotificationEvidence(messageID:%q){statusHistory{status timestamp}}}`, id))
			require.Empty(t, evidence.Errors)
			var timeline struct {
				AlertNotificationEvidence struct {
					StatusHistory []struct {
						Status, Timestamp string
					}
				}
			}
			require.NoError(t, json.Unmarshal(evidence.Data, &timeline))
			require.NotEmpty(t, timeline.AlertNotificationEvidence.StatusHistory)

			if tc.destination == "SMS" {
				// Status delivery must also find the contracted Single as the
				// original send, even though the queue row began as a bundle.
				keepAlert.Close()
				phone.ExpectSMS("closed", "surviving alert")
			}
		})
	}
}
