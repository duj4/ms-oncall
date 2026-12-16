package smoke

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

func TestMaxBodyResponse(t *testing.T) {
	t.Parallel()

	h := harness.NewHarness(t, genericAPISQL, "")
	defer h.Close()

	// A body-size rejection alone cannot prove the fixture could notify.
	require.Equal(t, int64(1), sd8Scalar(t, h, `
		SELECT count(*) FROM integration_keys k
		JOIN services s ON s.id=k.service_id
		JOIN escalation_policies p ON p.id=s.escalation_policy_id AND p.organization_id=s.organization_id
		JOIN escalation_policy_steps step ON step.escalation_policy_id=p.id
		JOIN escalation_policy_actions a ON a.escalation_policy_step_id=step.id
		JOIN user_organization_assignments u ON u.user_id=a.user_id AND u.effective_normal_organization_id=s.organization_id
		JOIN user_notification_rules r ON r.user_id=u.user_id AND r.delay_minutes=0
		JOIN user_contact_methods c ON c.id=r.contact_method_id AND c.user_id=u.user_id
		WHERE k.id=$1 AND k.type='generic' AND k.revoked_at IS NULL AND k.expires_at>now()
			AND s.id=$2 AND s.organization_id=$3 AND c.id=$4 AND NOT c.pending AND NOT c.disabled`,
		h.UUID("int_key"), h.UUID("sid"), harness.SmokeOrganizationID, h.UUID("cm1")))

	u := h.URL() + "/v1/api/alerts?key=" + h.UUID("int_key")

	// Create a 1MB payload (1024 * 1024 bytes = 1MB)
	// This exceeds the default 256KB limit
	largePayload := strings.Repeat("x", 1024*1024)
	payload := `{"summary": "large payload", "details": "` + largePayload + `"}`

	resp, err := http.Post(u, "application/json", bytes.NewBufferString(payload))
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should get 413 Request Entity Too Large
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	t.Logf("Status Code: %d, Body: %s", resp.StatusCode, string(body))

	require.Equal(t, 413, resp.StatusCode, "expected 413 Request Entity Too Large")

	bodyStr := string(body)
	require.Contains(t, bodyStr, "Request Entity Too Large")
	require.Contains(t, bodyStr, "max body:")
	checkIngress(t, h, "generic")
}
