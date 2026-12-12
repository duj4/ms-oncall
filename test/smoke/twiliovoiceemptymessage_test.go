package smoke

import (
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioVoiceEmptyMessage checks that an appropriate voice call is made when alert has empty summary.
func TestTwilioVoiceEmptyMessage(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role)
	values 
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value, pending)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'VOICE', {{phone "1"}}, false);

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

	insert into alerts (service_id, source, summary, details, dedup_key)
	values
		({{uuid "sid"}}, 'manual', '', '', 'auto:1:smoke:twiliovoiceemptymessage_test:1:1');

`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	d1 := h.Twilio(t).Device(h.Phone("1"))
	d1.ExpectVoice("No summary provided")
}
