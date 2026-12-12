package smoke

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSMSReplyLimit checks for a limit on passive replies (no action was taken due to error or already closed, etc).
func TestTwilioSMSReplyLimit(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role) 
	values 
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value, pending, enable_status_updates)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false, false);

	insert into user_notification_rules (user_id, contact_method_id, delay_minutes) 
	values
		({{uuid "user"}}, {{uuid "cm1"}}, 0);

	insert into escalation_policies (id, name, organization_id)
	values
		({{uuid "eid"}}, 'esc policy', {{smokeOrganizationID}});
	insert into escalation_policy_steps (id, escalation_policy_id, delay)
	values
		({{uuid "esid"}}, {{uuid "eid"}}, 60);
	insert into escalation_policy_actions (escalation_policy_step_id, user_id) 
	values 
		({{uuid "esid"}}, {{uuid "user"}});

	insert into services (id, escalation_policy_id, name, organization_id)
	values
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});;

`

	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	tw := h.Twilio(t)
	d1 := tw.Device(h.Phone("1"))

	a := h.CreateAlert(h.UUID("sid"), "test1")
	sms := d1.ExpectSMS("test1", "to ack", "to close", "to escalate")
	reply := notificationReply(t, sms, 1)
	db := h.App().DB()
	require.Eventually(t, func() bool {
		var accepted bool
		err := db.QueryRow(`SELECT EXISTS (SELECT FROM outgoing_messages
			WHERE alert_id=$1 AND message_type='alert_notification'
			  AND last_status IN ('sent','delivered','read'))`, a.ID()).Scan(&accepted)
		return err == nil && accepted
	}, 5*time.Second, 20*time.Millisecond)

	// Only the inbound response handler can send a reply during this phase.
	// The initial notification has finished and SMS status updates are disabled.
	for i := 0; i < 5; i++ {
		d1.SendSMS("nonsense")
		d1.ExpectSMS("reference from the notification")
	}

	for _, rejected := range []string{"nonsense", "ack", "1 00000000000"} {
		d1.SendSMS(rejected)
	}
	tw.WaitAndAssert()
	multiAckStatus(t, h, a.ID(), "triggered")

	sms.ThenReply(reply).ThenExpect("Response applied to 1 of 1 notified alerts.")
	multiAckStatus(t, h, a.ID(), "active")

	d1.SendSMS("ack")
	d1.ExpectSMS("reference from the notification")
	d1.SendSMS("1 00000000000")
	d1.ExpectSMS("Response unavailable")
	sms.ThenReply(reply).ThenExpect("Response applied to 1 of 1 notified alerts.")
	tw.WaitAndAssert()
	multiAckStatus(t, h, a.ID(), "active")
	var sends, acknowledgments, applied int
	require.NoError(t, db.QueryRow(`SELECT
		(SELECT count(*) FROM outgoing_messages WHERE contact_method_id=$2),
		(SELECT count(*) FROM alert_logs WHERE alert_id=$1 AND event='acknowledged'),
		(SELECT count(*) FROM alert_notification_response_results
		 WHERE alert_id=$1 AND action='acknowledge' AND outcome='applied')`, a.ID(), h.UUID("cm1")).
		Scan(&sends, &acknowledgments, &applied))
	require.Equal(t, [3]int{1, 1, 1}, [3]int{sends, acknowledgments, applied})
}
