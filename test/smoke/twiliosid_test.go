package smoke

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSID checks that messages to SMS and Voice numbers work when using a Messaging Service SID for Twilio.FromNumber.
func TestTwilioSID(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role) 
	values 
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value, pending)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false),
		({{uuid "cm2"}}, {{uuid "user"}}, 'personal', 'VOICE', {{phone "1"}}, false);

	insert into user_notification_rules (user_id, contact_method_id, delay_minutes) 
	values
		({{uuid "user"}}, {{uuid "cm1"}}, 0),
		({{uuid "user"}}, {{uuid "cm2"}}, 0),
		({{uuid "user"}}, {{uuid "cm1"}}, 30),
		({{uuid "user"}}, {{uuid "cm2"}}, 30);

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
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	h.SetConfigValue("Twilio.MessagingServiceSID", h.TwilioMessagingService())

	a := h.CreateAlert(h.UUID("sid"), "testing")

	tw := h.Twilio(t)
	d1 := tw.Device(h.Phone("1"))

	sms := d1.ExpectSMS("testing")

	// should use a messaging service number
	assert.NotEqual(t, h.TwilioNumber(""), sms.From())
	sms.ThenReply(notificationReply(t, sms, 1)).
		ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, a.ID(), "active")

	d1.ExpectVoice("testing").
		ThenPress("6").
		ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, a.ID(), "closed")

	h.FastForward(time.Hour)
	tw.WaitAndAssert()
}
