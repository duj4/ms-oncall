package smoke

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/target/goalert/test/smoke/harness"
)

// TestMessageBundle_SMS checks that SMS status updates and alert notifications are bundled when General.MessageBundles is enabled.
func TestMessageBundle_SMS(t *testing.T) {
	t.Parallel()

	sql := `
		insert into users (id, role, name, email) 
		values 
			({{uuid "user"}}, 'user', 'bob', 'joe');
		insert into user_contact_methods (id, user_id, name, type, value, pending)
		values
			({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false);
		insert into user_notification_rules (user_id, contact_method_id, delay_minutes) 
		values
			({{uuid "user"}}, {{uuid "cm1"}}, 0);
		update users set alert_status_log_contact_method_id = {{uuid "cm1"}}
		where id = {{uuid "user"}};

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
			({{uuid "sid"}}, {{uuid "eid"}}, 'My Service', {{smokeOrganizationID}}),
			({{uuid "other-sid"}}, {{uuid "eid"}}, 'Other Service', {{smokeOrganizationID}});
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	h.SetConfigValue("General.DisableMessageBundles", "false")
	h.SetConfigValue("General.ShortURL", "http://sho.rt")

	h.CreateAlert(h.UUID("sid"), "test1")
	h.CreateAlert(h.UUID("sid"), "test2")
	h.CreateAlert(h.UUID("sid"), "test3")
	h.CreateAlert(h.UUID("other-sid"), "test4")

	tw := h.Twilio(t)
	d1 := tw.Device(h.Phone("1"))

	bundle := d1.ExpectSMS("4 unacked", "to close these alerts")
	reply := notificationReply(t, bundle, 1)
	late := h.CreateAlert(h.UUID("sid"), "later alert")
	bundle.ThenReply(reply).ThenExpect("Response applied to 4 of 4 notified alerts.")
	for _, id := range []int{1, 2, 3, 4} {
		multiAckStatus(t, h, id, "active")
	}
	multiAckStatus(t, h, late.ID(), "triggered")
	bundle.ThenReply(reply).ThenExpect("Response applied to 4 of 4 notified alerts.")
	var count int
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `
		SELECT count(*) FROM alert_notification_response_results WHERE action='acknowledge' AND outcome='applied'`).Scan(&count))
	require.Equal(t, 4, count)
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `
		SELECT count(*) FROM product_audit_events WHERE operation='notification_response.apply' AND outcome='committed'`).Scan(&count))
	require.Equal(t, 4, count)
	closed := h.GraphQLQuery2(`mutation{updateAlerts(input:{alertIDs:[1],newStatus:StatusClosed}){alertID}}`)
	require.Empty(t, closed.Errors)
	bundle.ThenReply(notificationReply(t, bundle, 2)).ThenExpect("Response applied to 3 of 4 notified alerts.")
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `
		SELECT count(*) FROM alert_notification_response_results WHERE action='close' AND outcome='ineligible'`).Scan(&count))
	require.Equal(t, 1, count)
	var logicalID string
	require.NoError(t, h.App().DB().QueryRow(`
		SELECT id FROM logical_alert_notifications WHERE original_member_count=4`).Scan(&logicalID))
	evidenceQuery := fmt.Sprintf(`{alertNotificationEvidence(messageID:%q){
		originalMemberCount members{alertID serviceID} deliveryAttempts{id state} responses{alertID action outcome}
	}}`, logicalID)
	evidence := h.GraphQLQuery2(evidenceQuery)
	require.Empty(t, evidence.Errors)
	require.Contains(t, string(evidence.Data), `"originalMemberCount":4`)
	require.Contains(t, string(evidence.Data), `"outcome":"ineligible"`)
	member := h.GraphQLQueryUserT(t, h.UUID("user"), evidenceQuery)
	require.NotEmpty(t, member.Errors)
	member = h.GraphQLQueryUserT(t, h.UUID("user"), fmt.Sprintf(`{messageStatusHistory(id:%q){status}}`, logicalID))
	require.NotEmpty(t, member.Errors)
	multiAckStatus(t, h, late.ID(), "triggered")
	d1.ExpectSMS("later alert")
}

var notificationReference = regexp.MustCompile(`Reply '1 ([0-9]{11,29})'`)

func notificationReply(t *testing.T, sms harness.ExpectedSMS, action int) string {
	t.Helper()
	match := notificationReference.FindStringSubmatch(sms.Body())
	require.Len(t, match, 2, "expected a notification-specific reply reference")
	return fmt.Sprintf("%d %s", action, match[1])
}
