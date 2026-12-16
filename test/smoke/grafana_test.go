package smoke

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

func TestGrafana(t *testing.T) {
	t.Parallel()

	const sql = integrationServiceSQL + `
	insert into integration_keys (id, type, name, service_id)
	values ({{uuid "int_key"}}, 'grafana', 'my key', {{uuid "sid"}});
`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	url := h.URL() + "/v1/webhooks/grafana?integration_key=" + h.UUID("int_key")

	resp, err := http.Post(url, "application/json", bytes.NewBufferString(`
		{
			"ruleName": "bob",
			"ruleId": 1,
			"message": "test",
			"state": "alerting",
			"title": "woot",
			"ruleUrl": "dontcare"
		}
	`))
	if err != nil {
		t.Fatal("post to grafana endpoint failed:", err)
	} else if resp.StatusCode != 200 {
		t.Error("non-200 response:", resp.Status)
	}
	resp.Body.Close()

	sms := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("bob")
	checkIngress(t, h, "grafana", ingressAlert{
		route: singleServiceRoute, summary: "bob", details: "test",
		sms: []harness.ExpectedSMS{sms},
	})
}
