package smoke

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSMSReplyCode checks that reply codes work properly.
func TestTwilioSMSReplyCode(t *testing.T) {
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

	a := h.CreateAlert(h.UUID("sid"), "test1")
	first := d1.ExpectSMS("test1")
	ack := notificationReply(t, first, 1)
	first.ThenReply(ack).ThenExpect("Response applied to 1 of 1 notified alerts")

	b := h.CreateAlert(h.UUID("sid"), "test2")
	second := d1.ExpectSMS("test2")
	require.NotEqual(t, ack, notificationReply(t, second, 1))
	first.ThenReply(ack).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, a.ID(), "active")
	multiAckStatus(t, h, b.ID(), "triggered")
	first.ThenReply(notificationReply(t, first, 2)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, a.ID(), "closed")
	multiAckStatus(t, h, b.ID(), "triggered")
	second.ThenReply("close 2").ThenExpect("reference from the notification")
	multiAckStatus(t, h, b.ID(), "triggered")
	second.ThenReply(notificationReply(t, second, 2)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, b.ID(), "closed")
}
