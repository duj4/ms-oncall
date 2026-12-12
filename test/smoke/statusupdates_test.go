package smoke

import (
	"bytes"
	"net/http"
	"net/url"
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestStatusUpdates checks delivery of status changes to a subscribed contact
// method and suppression for the user who caused the change.
func TestStatusUpdates(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role) 
	values 
		({{uuid "user"}}, 'bob', 'joe@test.com', 'admin');
	insert into user_contact_methods (id, user_id, name, type, value, pending, enable_status_updates)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false, true);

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

	insert into integration_keys (id, service_id, type, name)
	values
		({{uuid "int1"}}, {{uuid "sid"}}, 'generic', 'test');
`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	post := func(summary, action string) {
		t.Helper()
		u := h.URL() + "/v1/api/alerts?key=" + h.UUID("int1")
		v := make(url.Values)
		v.Set("summary", summary)
		v.Set("action", action)
		resp, err := http.Post(u, "application/x-www-form-urlencoded", bytes.NewBufferString(v.Encode()))
		if err != nil {
			t.Fatal("post to generic endpoint failed:", err)
		} else if resp.StatusCode/100 != 2 {
			t.Error("non-2xx response:", resp.Status)
		}
		resp.Body.Close()
	}

	tw := h.Twilio(t)
	d1 := tw.Device(h.Phone("1"))

	post("first alert", "trigger")
	d1.ExpectSMS("first alert")
	post("second alert", "trigger")
	d1.ExpectSMS("second alert")

	post("first alert", "close")
	d1.ExpectSMS("closed")

	post("second alert", "close")
	d1.ExpectSMS("closed")

	// Ensure status updates are not sent to the user that caused them.
	a := h.CreateAlert(h.UUID("sid"), "third alert")
	third := d1.ExpectSMS("third alert")
	third.ThenReply(notificationReply(t, third, 2)).ThenExpect("Response applied to 1 of 1 notified alerts")
	multiAckStatus(t, h, a.ID(), "closed")
	h.Trigger()
	tw.WaitAndAssert()
}
