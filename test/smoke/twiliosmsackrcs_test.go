package smoke

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestTwilioSMSAck checks that an RCS ack message is processed.
func TestTwilioSMSAckRCS(t *testing.T) {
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
		({{uuid "user"}}, {{uuid "cm1"}}, 0),
		({{uuid "user"}}, {{uuid "cm1"}}, 30);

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
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	rcsSenderID, msgSvcID := h.TwilioMessagingServiceRCS()

	h.SetConfigValue("Twilio.MessagingServiceSID", msgSvcID)
	h.SetConfigValue("Twilio.RCSSenderID", rcsSenderID)

	tw := h.Twilio(t)
	d1 := tw.Device(h.Phone("1"))

	a := h.CreateAlert(h.UUID("sid"), "testing")
	sms := d1.ExpectSMS("testing")
	require.True(t, sms.From() == "rcs:"+rcsSenderID, "expected the configured RCS sender")
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		var attempt string
		var digest []byte
		err := h.App().DB().QueryRow(`SELECT d.id,d.route_digest FROM alert_notification_delivery_attempts d
			JOIN logical_alert_notification_members m USING (notification_id) WHERE m.alert_id=$1 AND d.status='accepted'`, a.ID()).Scan(&attempt, &digest)
		if assert.NoError(t, err) {
			want := sha256.Sum256([]byte(attempt + "\x00" + rcsSenderID))
			assert.True(t, string(want[:]) == string(digest), "expected an accepted attempt bound to the RCS route")
		}
	}, 5*time.Second, 100*time.Millisecond)
	sms.ThenReply(notificationReply(t, sms, 1)).ThenExpect("Response applied to 1 of 1 notified alerts")

	h.FastForward(time.Hour)

	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		resp := h.GraphQLQuery2(fmt.Sprintf(`{alert(id: %d) {recentEvents{nodes{message, state{ details, status, formattedSrcValue}}}}}`, a.ID()))
		var respData struct {
			Alert struct {
				RecentEvents struct {
					Nodes []struct {
						Message string
						State   struct {
							Details           string
							Status            string
							FormattedSrcValue string
						}
					}
				}
			}
		}
		err := json.Unmarshal(resp.Data, &respData)
		require.NoError(t, err)
		msgs := respData.Alert.RecentEvents.Nodes
		require.Len(t, msgs, 4)

		// note: log is in reverse order
		assert.Contains(t, msgs[0].Message, "Acknowledged by bob")
		assert.Contains(t, msgs[1].Message, "Notification sent to bob")
		assert.Contains(t, msgs[1].State.Details, "read")
		assert.Contains(t, msgs[2].Message, "Escalated")
		assert.Contains(t, msgs[3].Message, "Created")
	}, 15*time.Second, time.Second)
}
