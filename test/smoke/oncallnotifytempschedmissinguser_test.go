package smoke

import (
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestOnCallNotifyTempSchedMissingUser will validate that a temporary schedule shift for a user that
// no longer exists does not cause repeated on-change notifications
func TestOnCallNotifyTempSchedMissingUser(t *testing.T) {
	t.Parallel()
	baseURL, messages := recordedWebhookChannels(t, "/test1")

	// "deleted-user" is intentionally not inserted into the users table
	sql := `
	insert into users (id, name, email, role)
	values
		({{uuid "uid"}}, 'bob', 'bob@example.com', 'user');

	insert into schedules (id, name, time_zone, organization_id)
	values
		({{uuid "sid"}}, 'testschedule', 'UTC', {{smokeOrganizationID}});

	insert into notification_channels (id, type, name, value)
	values
		({{uuid "chan1"}}, 'WEBHOOK', '#test1', '` + baseURL + `/test1');

	insert into schedule_data (schedule_id, data)
	values
		({{uuid "sid"}}, ('{"V1":{
			"OnCallNotificationRules": [{"ID":"' || {{uuid "sid"}} || ':0", "ChannelID": {{uuidJSON "chan1"}} }],
			"TemporarySchedules": [{
				"Start": "0000-08-24T21:03:54Z",
				"End": "9999-08-24T21:03:54Z",
				"Shifts": [
					{"Start": "0000-08-24T21:03:54Z", "End": "9999-08-24T21:03:54Z", "UserID": {{uuidJSON "uid"}} },
					{"Start": "0000-08-24T21:03:54Z", "End": "9999-08-24T21:03:54Z", "UserID": {{uuidJSON "deleted-user"}} }
				]
			}]
		}}')::jsonb);
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	expectWebhookOnCall(t, messages["/test1"], "testschedule", "bob")

	// On-call is not changing, so additional engine cycles must not produce more notifications
	h.Trigger()
	h.Trigger()
	h.Trigger()
	select {
	case <-messages["/test1"]:
		t.Fatal("unchanged schedule produced another webhook delivery")
	default:
	}
}
