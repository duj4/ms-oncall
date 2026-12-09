package smoke

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/alert"
)

func TestTraditionalIntegrationKeyProviderIngress(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	cases := []struct {
		kind, payload, open, resolved string
	}{
		{
			"grafana",
			`{"version":"1","alerts":[{"status":"%s","labels":{"alertname":"Synthetic Grafana"},"annotations":{"summary":"Synthetic Grafana"},"fingerprint":"51443"}]}`,
			"firing", "resolved",
		},
		{
			"prometheusAlertmanager",
			`{"status":"%s","receiver":"synthetic","alerts":[{"labels":{"alertname":"Synthetic Alertmanager"},"annotations":{"summary":"Synthetic Alertmanager"}}],"commonAnnotations":{"summary":"Synthetic Alertmanager"}}`,
			"firing", "resolved",
		},
		{
			"site24x7",
			`{"STATUS":"%s","MONITORNAME":"Synthetic Site24x7"}`,
			"DOWN", "UP",
		},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			key := f.issue(t, "Provider "+tc.kind, tc.kind, "")
			route := fmt.Sprintf("/api/v2/%s/incoming?dedup=synthetic-provider", tc.kind)
			if tc.kind == "prometheusAlertmanager" {
				route = "/api/v2/prometheusalertmanager/incoming?dedup=synthetic-provider"
			}
			send := func(state string, code int) {
				t.Helper()
				lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, route, key.Credential,
					fmt.Sprintf(tc.payload, state), true).requireCode(t, code)
			}
			check := func(want alert.Status) {
				t.Helper()
				var status string
				err := f.h.App().DB().QueryRowContext(t.Context(), `SELECT status::text
					FROM alerts WHERE service_id=$1 AND source::text=$2`, f.h.UUID("service-a"), tc.kind).Scan(&status)
				require.NoError(t, err)
				require.Equal(t, string(want), status)
			}
			send(tc.open, http.StatusOK)
			check(alert.StatusTriggered)
			send(tc.resolved, http.StatusOK)
			check(alert.StatusClosed)
			require.Empty(t, f.revoke(t, key.ID).Errors)
			send(tc.open, http.StatusUnauthorized)
			check(alert.StatusClosed)
			require.Equal(t, int64(1), sd8Scalar(t, f.h, `SELECT count(*) FROM alerts WHERE service_id=$1 AND source::text=$2`, f.h.UUID("service-a"), tc.kind))
		})
	}
}
