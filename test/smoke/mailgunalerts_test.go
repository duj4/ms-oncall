package smoke

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestMailgunAlerts tests that GoAlert responds and
// processes Mailgun requests appropriately.
func TestMailgunAlerts(t *testing.T) {
	t.Parallel()

	const sql = integrationServiceSQL + `
	insert into integration_keys (id, type, name, service_id)
	values ({{uuid "int_key"}}, 'email', 'my key', {{uuid "sid"}});
`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	cfg := h.Config()

	v := make(url.Values)
	v.Set("recipient", h.UUID("int_key")+"@"+cfg.Mailgun.EmailDomain)
	v.Set("from", "foo@example.com")
	v.Set("subject", "test alert")
	v.Set("body-plain", "details")

	timestamp := time.Now().Format(time.RFC3339)
	token := "some-token"
	v.Set("timestamp", timestamp)
	v.Set("token", token)

	hm := hmac.New(sha256.New, []byte(cfg.Mailgun.APIKey))
	_, _ = io.WriteString(hm, timestamp)
	_, _ = io.WriteString(hm, token)
	calculatedSignature := hm.Sum(nil)

	v.Set("signature", hex.EncodeToString(calculatedSignature))

	post := func(path string, status int) {
		t.Helper()
		resp, err := http.PostForm(h.URL()+path, v)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, status, resp.StatusCode, path)
	}

	const v2 = "/api/v2/mailgun/incoming"
	const v1 = "/v1/webhooks/mailgun"
	post(v2, http.StatusOK)
	first := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("test alert")

	v.Set("subject", "second alert")
	post(v1, http.StatusOK)
	second := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("second alert")

	v.Set("recipient", "w"+h.UUID("int_key")+"@"+cfg.Mailgun.EmailDomain)
	post(v2, http.StatusNotAcceptable)
	v.Set("recipient", h.UUID("int_key")+"@"+cfg.Mailgun.EmailDomain)
	v.Set("body-plain", strings.Repeat("too big", 1<<20)) // ~7MiB
	post(v2, http.StatusNotAcceptable)
	post(v1, http.StatusNotAcceptable)

	checkIngress(t, h, "email",
		ingressAlert{route: singleServiceRoute, summary: "test alert", details: "details", sms: []harness.ExpectedSMS{first}},
		ingressAlert{route: singleServiceRoute, summary: "second alert", details: "details", sms: []harness.ExpectedSMS{second}},
	)
}
