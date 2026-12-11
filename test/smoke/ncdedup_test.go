package smoke

import (
	"github.com/stretchr/testify/require"
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestNCDedup tests that deduplicated notification_channels continue to function in schedule_data.
func TestNCDedup(t *testing.T) {
	t.Parallel()
	baseURL, messages := recordedWebhookChannels(t, "/chan1")

	sql := `
	insert into users (id, name, email, role) values
		({{uuid "uid"}}, 'bob', '', 'user');

	insert into schedules (id, name, time_zone, organization_id) values
		({{uuid "sched1"}}, 'schedule 1', 'UTC', {{smokeOrganizationID}}),
		({{uuid "sched2"}}, 'schedule 2', 'UTC', {{smokeOrganizationID}}),
		({{uuid "sched3"}}, 'schedule 3', 'UTC', {{smokeOrganizationID}});
	
	insert into schedule_rules (schedule_id, sunday, monday, tuesday, wednesday, thursday, friday, saturday, start_time, end_time, tgt_user_id) values
		({{uuid "sched1"}}, true, true, true, true, true, true, true, '00:00:00', '00:00:00', {{uuid "uid"}}),
		({{uuid "sched2"}}, true, true, true, true, true, true, true, '00:00:00', '00:00:00', {{uuid "uid"}}),
		({{uuid "sched3"}}, true, true, true, true, true, true, true, '00:00:00', '00:00:00', {{uuid "uid"}});

	insert into notification_channels (id, type, name, value, created_at) values
		({{uuid "nc1"}}, 'WEBHOOK', 'chan 1', '` + baseURL + `/chan1', now());


	insert into schedule_data (schedule_id, data) values
		({{uuid "sched1"}}, ('{"V1": {"TemporarySchedules":null,"OnCallNotificationRules": [{  "ID":"' || {{uuid "sched1"}} || ':0", "ChannelID": {{uuidJSON "nc1"}} }] } }')::jsonb),
		({{uuid "sched2"}}, ('{"V1": {"TemporarySchedules":null,"OnCallNotificationRules": [{  "ID":"' || {{uuid "sched2"}} || ':0", "ChannelID": {{uuidJSON "nc1"}} }] } }')::jsonb);
	`

	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	first := takeWebhookChannelMessage(t, messages["/chan1"])
	second := takeWebhookChannelMessage(t, messages["/chan1"])
	require.ElementsMatch(t, []string{"schedule 1", "schedule 2"}, []string{first.ScheduleName, second.ScheduleName})
	require.Equal(t, "ScheduleOnCallUsers", first.Type)
	require.Equal(t, "ScheduleOnCallUsers", second.Type)
}
