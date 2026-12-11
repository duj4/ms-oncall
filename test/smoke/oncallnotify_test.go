package smoke

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/schedule/rule"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/timeutil"
)

// TestOnCallNotify will validate that on-change notifications are sent for schedules.
func TestOnCallNotify(t *testing.T) {
	t.Parallel()
	baseURL, messages := recordedWebhookChannels(t, "/test1", "/test2")

	sql := `
	insert into users (id, name, email, role)
	values
		({{uuid "uid"}}, 'bob', 'bob@example.com', 'user'),
		({{uuid "uid2"}}, 'joe', 'joe@example.com', 'user');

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
		({{uuid "sid"}}, ('{"V1":{"TemporarySchedules":null,"OnCallNotificationRules": [{"ID":"' || {{uuid "sid"}} || ':0", "ChannelID": {{uuidJSON "chan1"}} }, {"ID":"' || {{uuid "sid"}} || ':1", "ChannelID": {{uuidJSON "chan2"}} }]}}')::jsonb);
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	expectWebhookOnCall(t, messages["/test1"], "testschedule", "bob")
	expectWebhookOnCall(t, messages["/test2"], "testschedule", "bob")

	h.FastForward(time.Hour)

	ctx := permission.SystemContext(context.Background(), "Test")
	_, err := h.App().ScheduleRuleStore.CreateRuleTx(ctx, nil, &rule.Rule{
		ID:            uuid.New().String(),
		ScheduleID:    h.UUID("sid"),
		WeekdayFilter: timeutil.EveryDay(),
		Target:        assignment.UserTarget(h.UUID("uid2")),
	})
	require.NoError(t, err)

	expectWebhookOnCall(t, messages["/test1"], "testschedule", "bob", "joe")
	expectWebhookOnCall(t, messages["/test2"], "testschedule", "bob", "joe")
}
