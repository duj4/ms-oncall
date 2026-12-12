package smoke

import (
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSMSReplyLimit checks for a limit on passive replies (no action was taken due to error or already closed, etc).
func TestTwilioSMSReplyLimit(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role) 
	values 
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value, pending)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false);

	insert into user_notification_rules (user_id, contact_method_id, delay_minutes) 
	values
		({{uuid "user"}}, {{uuid "cm1"}}, 0);

	insert into escalation_policies (id, name, organization_id)
	values
		({{uuid "eid"}}, 'esc policy', {{smokeOrganizationID}});
	insert into escalation_policy_steps (id, escalation_policy_id) 
	values
		({{uuid "esid"}}, {{uuid "eid"}});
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

	for i := 0; i < 10; i++ {
		d1.SendSMS("nonsense")
	}

	// only expect 5 replies before we hit the limit
	for i := 0; i < 5; i++ {
		d1.ExpectSMS("reference from the notification")
	}

	a := h.CreateAlert(h.UUID("sid"), "test1")
	sms := d1.ExpectSMS("test1", "to ack", "to close", "to escalate")
	sms.ThenReply(notificationReply(t, sms, 1)).
		ThenExpect("Response applied to 1 of 1 notified alerts.")
	multiAckStatus(t, h, a.ID(), "active")

	// A different passive reply proves the successful action reset the limiter.
	d1.SendSMS("1 00000000000")
	d1.ExpectSMS("Response unavailable")
	multiAckStatus(t, h, a.ID(), "active")
}
