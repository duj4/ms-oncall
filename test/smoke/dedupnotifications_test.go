package smoke

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestDedupNotifications tests that if a single contact method is
// used multiple times in a user's notification rules and if engine
// experiences a disruption and resumes after the notification rule delay,
// that only a single notification is generated.
func TestDedupNotifications(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role)
	values
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value, pending)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false),
		({{uuid "cm2"}}, {{uuid "user"}}, 'email', 'EMAIL', {{email "1"}}, false);

	insert into user_notification_rules (user_id, contact_method_id, delay_minutes) 
	values
		({{uuid "user"}}, {{uuid "cm1"}}, 1),
		({{uuid "user"}}, {{uuid "cm1"}}, 2),
		({{uuid "user"}}, {{uuid "cm2"}}, 1),
		({{uuid "user"}}, {{uuid "cm2"}}, 2);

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
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});
`

	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	a := h.CreateAlert(h.UUID("sid"), "testing")
	h.Trigger()
	require.NoError(t, h.App().Pause(context.Background()))
	var paths int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM notification_stage_paths
		WHERE alert_id=$1 AND queued_at IS NULL`, a.ID()).Scan(&paths))
	require.Equal(t, 4, paths)

	h.FastForward(time.Minute * 3)
	require.NoError(t, h.App().Resume(context.Background()))

	tw := h.Twilio(t)
	tw.Device(h.Phone("1")).ExpectSMS("testing", "to ack")
	h.SMTP().ExpectMessage(h.Email("1"), "testing")
	for i, cm := range []string{h.UUID("cm1"), h.UUID("cm2")} {
		if !t.Run([]string{"sms", "email"}[i], func(t *testing.T) {
			require.Eventually(t, func() bool {
				var sent, bundled int
				err := h.App().DB().QueryRow(`SELECT count(*) FILTER (WHERE sent_at IS NOT NULL),
				count(*) FILTER (WHERE last_status='bundled') FROM outgoing_messages
				WHERE alert_id=$1 AND contact_method_id=$2 AND message_type='alert_notification'`, a.ID(), cm).Scan(&sent, &bundled)
				return err == nil && sent == 1 && bundled == 1
			}, 5*time.Second, 20*time.Millisecond)
		}) {
			return
		}
	}
	h.SMTP().WaitAndAssert()
	tw.WaitAndAssert()
}
