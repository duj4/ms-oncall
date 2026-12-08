package smoke

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
)

func TestContactMethodSecurityProjectionBrowser(t *testing.T) {
	executable := os.Getenv("CONTACT_HEALTH_CHROMIUM_EXECUTABLE")
	require.NotEmpty(t, executable)
	f := globalOrganizationFixture(t)
	owner := f.h.UUID("b")
	raw := "https://example.invalid/v1/goalert/contact-method/browser-fixture"
	s2Exec(t, f, `INSERT INTO user_contact_methods(user_id,name,type,value,disabled,pending)
		VALUES ($1,'Browser Webhook','WEBHOOK',$2,false,false)`, owner, raw)
	data, err := json.Marshal(map[string]string{
		"url": f.h.URL(), "cookieName": auth.CookieName,
		"platform": f.tokens["pd0"], "owner": f.tokens["b"], "member": f.tokens["om"],
		"ownerID": owner, "name": s2Scalar(t, f, "SELECT name FROM users WHERE id=$1", owner),
	})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), "node", "testdata/contact-security-browser.ts")
	cmd.Stdin = bytes.NewReader(data)
	output, err := cmd.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
}
