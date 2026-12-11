package smoke

import (
	"github.com/stretchr/testify/require"
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestStatusUpdatesChannel tests status updates to notification channels.
func TestStatusUpdatesChannel(t *testing.T) {
	t.Parallel()
	baseURL, messages := recordedWebhookChannels(t, "/test")

	sql := `
	insert into escalation_policies (id, name, organization_id)
	values
		({{uuid "eid"}}, 'esc policy', {{smokeOrganizationID}});
	insert into escalation_policy_steps (id, escalation_policy_id) 
	values
		({{uuid "esid"}}, {{uuid "eid"}});

	insert into notification_channels (id, type, name, value)
	values
		({{uuid "chan"}}, 'WEBHOOK', '#test', '` + baseURL + `/test');

	insert into escalation_policy_actions (escalation_policy_step_id, channel_id) 
	values 
		({{uuid "esid"}}, {{uuid "chan"}});

	insert into services (id, escalation_policy_id, name, organization_id)
	values
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	a := h.CreateAlertWithDetails(h.UUID("sid"), "testing", "details")
	msg := takeWebhookChannelMessage(t, messages["/test"])
	require.Equal(t, "Alert", msg.Type)
	require.Equal(t, "testing", msg.Summary)
	require.Equal(t, "details", msg.Details)

	checkUpdate := func(update webhookChannelMessage, event string) {
		t.Helper()
		require.Equal(t, "AlertStatus", update.Type)
		require.Equal(t, msg.Summary, update.Summary)
		require.Contains(t, update.LogEntry, event)
	}
	a.Ack()
	checkUpdate(takeWebhookChannelMessage(t, messages["/test"]), "Acknowledged")
	a.Escalate()
	first := takeWebhookChannelMessage(t, messages["/test"])
	second := takeWebhookChannelMessage(t, messages["/test"])
	if first.Type == "Alert" {
		first, second = second, first
	}
	checkUpdate(first, "Escalated")
	require.Equal(t, "Alert", second.Type)
	require.Equal(t, msg.Summary, second.Summary)
	a.Close()
	checkUpdate(takeWebhookChannelMessage(t, messages["/test"]), "Closed")
}
