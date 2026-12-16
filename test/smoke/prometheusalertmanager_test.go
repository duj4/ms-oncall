package smoke

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

func TestPrometheusAlertManager(t *testing.T) {
	t.Parallel()

	const sql = integrationServiceSQL + `
	insert into integration_keys (id, type, name, service_id)
	values ({{uuid "int_key"}}, 'prometheusAlertmanager', 'my key', {{uuid "sid"}});
`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	url := h.URL() + "/api/v2/prometheusalertmanager/incoming?token=" + h.UUID("int_key")

	resp, err := http.Post(url, "application/json", bytes.NewBufferString(`
		{
			"status": "firing",
			"receiver": "alert-name-receiver-1",
			"externalURL": "http://my.url",
			"alerts": [
				{
					"status": "firing",
					"labels": {"alertname": "TestAlert"},
					"annotations": {"summary": "My alert summary", "description": "My description"}
				}
			],
			"commonLabels": {"alertname": "InstanceDown", "instance": "foobar"},
			"commonAnnotations": {"alertname": "InstanceDown", "instance": "foobar"}
		}
		`))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, 200, resp.StatusCode, "HTTP response code")

	sms := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("InstanceDown")
	checkIngress(t, h, "prometheusAlertmanager", ingressAlert{
		route: singleServiceRoute, summary: "InstanceDown foobar", details: "My alert summary", dedup: "InstanceDown foobar",
		sms: []harness.ExpectedSMS{sms},
	})
}
