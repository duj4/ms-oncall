package smoke

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestStatusUpdatesNoLog tests status updates continue to work when no logs are present.
func TestStatusUpdatesNoLog(t *testing.T) {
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
	require.Equal(t, "Alert", takeWebhookChannelMessage(t, messages["/test"]).Type)

	// ensure no processing happens
	err := h.App().Pause(context.Background())
	require.NoError(t, err)
	a.Ack()

	_, err = h.App().DB().Exec("delete from alert_logs;")
	require.NoError(t, err)

	h.IgnoreErrorsWith("no log entry found for alert #1 status update (acknowledged), skipping")

	err = h.App().Resume(context.Background())
	require.NoError(t, err)

	h.Trigger()
	// first update should be skipped

	a.Close()

	update := takeWebhookChannelMessage(t, messages["/test"])
	require.Equal(t, "AlertStatus", update.Type)
	require.Equal(t, "testing", update.Summary)
	require.Contains(t, update.LogEntry, "Closed")
}
