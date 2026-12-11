package smoke

import (
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSMSReplyLast checks that an SMS reply message is processed with no number.
func TestTwilioSMSReplyLast(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role) 
	values 
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value) 
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}});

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
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});

	insert into alerts (id, service_id, summary, dedup_key)
	values
		(198, {{uuid "sid"}}, 'testing', 'auto:1:smoke:twiliosmsreplylast_test:1:1');

`
	for _, command := range []string{"ack", "a", "close", "c"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
			defer h.Close()
			d := h.Twilio(t).Device(h.Phone("1"))
			d.ExpectSMS("testing").ThenReply(command).ThenExpect("reference from the notification")
			multiAckStatus(t, h, 198, "triggered")
		})
	}
}
