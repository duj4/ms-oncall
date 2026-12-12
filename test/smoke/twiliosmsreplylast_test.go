package smoke

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSMSReplyLast checks that unbound replies cannot act on the latest alert.
func TestTwilioSMSReplyLast(t *testing.T) {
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
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});

	insert into alerts (id, service_id, summary, dedup_key)
	values
		(198, {{uuid "sid"}}, 'testing', 'auto:1:smoke:twiliosmsreplylast_test:1:1');

`
	for _, tc := range []struct {
		name     string
		commands []string
	}{
		{"legacy-verbs", []string{"ack", "a", "close", "c"}},
		{"legacy-codes", []string{"1a", "1c", "198a", "close 198"}},
		{"retired-service-codes", []string{"1aa", "1cc"}},
		{"incomplete-or-malformed", []string{"1", "2", "3", "3 broken"}},
		{"unknown-reference", []string{"1 00000000000"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
			defer h.Close()
			d := h.Twilio(t).Device(h.Phone("1"))
			original := d.ExpectSMS("testing", "to escalate")
			latest := h.CreateAlert(h.UUID("sid"), "later alert")
			d.ExpectSMS("later alert", "to escalate")
			for _, command := range tc.commands {
				want := "reference from the notification"
				if tc.name == "unknown-reference" {
					want = "Response unavailable"
				}
				original.ThenReply(command).ThenExpect(want)
				multiAckStatus(t, h, 198, "triggered")
				multiAckStatus(t, h, latest.ID(), "triggered")
			}
			// A valid reference from the older notification still addresses
			// only its own Alert, even after a newer notification was sent.
			original.ThenReply(notificationReply(t, original, 2)).ThenExpect("Response applied to 1 of 1 notified alerts.")
			multiAckStatus(t, h, 198, "closed")
			original.ThenReply(notificationReply(t, original, 3)).ThenExpect("No alerts changed")
			multiAckStatus(t, h, latest.ID(), "triggered")
			var applied int
			require.NoError(t, h.App().DB().QueryRow(`
				SELECT count(*) FROM alert_notification_response_results WHERE outcome = 'applied'`).Scan(&applied))
			require.Equal(t, 1, applied, strings.Join(tc.commands, ", "))
		})
	}
}
