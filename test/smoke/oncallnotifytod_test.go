package smoke

import (
	"testing"
	"time"

	"github.com/target/goalert/test/smoke/harness"
)

// TestOnCallNotifyTOD will test that time-of-day on-call notifications work.
func TestOnCallNotifyTOD(t *testing.T) {
	t.Parallel()
	baseURL, messages := recordedWebhookChannels(t, "/test1", "/test2")

	sql := `
	insert into users (id, name, email, role)
	values
		({{uuid "uid"}}, 'bob', 'bob@example.com', 'user');

	insert into schedules (id, name, time_zone, organization_id)
	values
		({{uuid "sid"}}, 'testschedule', 'UTC', {{smokeOrganizationID}});

	insert into schedule_rules (id, schedule_id, sunday, monday, tuesday, wednesday, thursday, friday, saturday, start_time, end_time, tgt_user_id)
	values
		({{uuid "ruleID"}}, {{uuid "sid"}}, true, true, true, true, true, true, true, '00:00:00', '00:00:00', {{uuid "uid"}});

	insert into notification_channels (id, type, name, value)
	values
		({{uuid "chan1"}}, 'WEBHOOK', '#test1', '` + baseURL + `/test1'),
		({{uuid "chan2"}}, 'WEBHOOK', '#test2', '` + baseURL + `/test2');
	
	insert into schedule_data (schedule_id, data)
	values
		({{uuid "sid"}}, ('{"V1":{"TemporarySchedules":null,"OnCallNotificationRules": [{"ID":"' || {{uuid "sid"}} || ':0", "ChannelID": {{uuidJSON "chan1"}}, "Time": "00:00" },{"ID":"' || {{uuid "sid"}} || ':1", "ChannelID": {{uuidJSON "chan1"}}, "Time": "01:00" },{"ID":"' || {{uuid "sid"}} || ':2", "ChannelID": {{uuidJSON "chan2"}}, "Time": "00:00" }]}}')::jsonb);
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	h.Trigger()

	h.FastForward(24 * time.Hour)

	// should only send 1 message to each channel
	expectWebhookOnCall(t, messages["/test1"], "testschedule", "bob")
	expectWebhookOnCall(t, messages["/test2"], "testschedule", "bob")
}
