package smoke

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

const integrationServiceSQL = `
	insert into users (id, name, email, role)
	values
		({{uuid "user"}}, 'bob', 'joe', 'user');

	insert into user_contact_methods (id, user_id, name, type, value, pending, disabled)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false, false);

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
`

const genericAPISQL = integrationServiceSQL + `
	insert into integration_keys (id, type, name, service_id)
	values
		({{uuid "int_key"}}, 'generic', 'my key', {{uuid "sid"}});
`

func TestGenericAPI(t *testing.T) {
	t.Parallel()

	h := harness.NewHarness(t, genericAPISQL, "")
	defer h.Close()

	u := h.URL() + "/v1/api/alerts?key=" + h.UUID("int_key")
	v := make(url.Values)
	v.Set("summary", "hello")
	v.Set("details", "woot")

	resp, err := http.Post(u, "application/x-www-form-urlencoded", bytes.NewBufferString(v.Encode()))
	require.NoError(t, err)
	require.Equal(t, 204, resp.StatusCode, "http status code")
	resp.Body.Close()

	first := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("hello")

	resp, err = http.Post(u, "application/json", strings.NewReader(`{"summary": "json"}`))
	require.NoError(t, err)
	require.Equal(t, 204, resp.StatusCode, "http status code")
	resp.Body.Close()

	second := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("json")

	req, err := http.NewRequest("POST", u, strings.NewReader(`{"summary": "json"}`))
	require.NoError(t, err)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode, "http status code")

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, `{"AlertID":2,"ServiceID":"`+h.UUID("sid")+`","IsNew":false}`, string(data), "json response (duplicate alert)")

	db, err := h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	checkSMSCallbacks(t, h, false)
	checkSMSCallbacks(t, h, false)
	checkSMSDeliveries(t, h, db, first, second)
	var duplicates int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM alert_logs WHERE alert_id=2 AND event='duplicate_suppressed'
		AND product_audit->>'operation'='alert.integration_ingress' AND product_audit->>'outcome'='committed'`).Scan(&duplicates))
	require.Equal(t, 1, duplicates)
}
