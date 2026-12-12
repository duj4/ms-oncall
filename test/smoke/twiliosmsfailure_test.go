package smoke

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSMSFailure checks that a confirmed permanent failure is retained without retry.
func TestTwilioSMSFailure(t *testing.T) {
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

	insert into alerts (service_id, summary, dedup_key)
	values
		({{uuid "sid"}}, 'testing', 'auto:1:smoke:twiliosmsfailure_test:1:1');

`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	tw := h.Twilio(t)
	d1 := tw.Device(h.Phone("1"))

	d1.RejectSMS("testing")

	require.Eventually(t, func() bool {
		var saved bool
		err := h.App().DB().QueryRow(`SELECT EXISTS(SELECT FROM outgoing_messages m
			JOIN alert_notification_delivery_attempts a ON a.notification_id=m.id
			JOIN alert_notification_delivery_status_events e ON e.attempt_id=a.id
			WHERE m.contact_method_id=$1 AND m.last_status='failed' AND m.next_retry_at IS NULL
			  AND e.status='failed')`, h.UUID("cm1")).Scan(&saved)
		return err == nil && saved
	}, 5*time.Second, 20*time.Millisecond)
}
