package smoke

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/test/smoke/harness"
)

func TestCrossOrganizationDirectoryBrowser(t *testing.T) {
	h := harness.NewHarness(t, directoryFixture, "")
	t.Cleanup(h.Close)
	owner := h.UUID("user-a")
	db := h.App().DB()
	_, err := db.ExecContext(t.Context(), "UPDATE user_organization_assignments SET organization_role='ORG_ADMIN' WHERE user_id=$1", owner)
	require.NoError(t, err)
	var name string
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT display_name FROM organizations WHERE id=$1", harness.SmokeOrganizationID).Scan(&name))
	var secondName string
	second := h.UUID("org-b")
	_, err = db.ExecContext(t.Context(), `INSERT INTO on_call_directory_organizations(organization_id,enabled) VALUES($1,true)`, second)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), "UPDATE normal_organizations SET iana_time_zone='Etc/UTC' WHERE organization_id=$1", second)
	require.NoError(t, err)
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT display_name FROM organizations WHERE id=$1", second).Scan(&secondName))
	addresses := []string{"browser-directory-a@example.invalid", "browser-directory-b@example.invalid"}
	for i, address := range addresses {
		result := h.GraphQLQueryUserT(t, owner, fmt.Sprintf(`mutation{createUserContactMethod(input:{userID:%q,type:EMAIL,value:%q,name:%q}){id}}`, owner, address, fmt.Sprintf("Synthetic Contact %d", i+1)))
		require.Empty(t, result.Errors)
		var data struct{ CreateUserContactMethod struct{ ID string } }
		require.NoError(t, json.Unmarshal(result.Data, &data))
		id := data.CreateUserContactMethod.ID
		request := h.GraphQLQueryUserT(t, owner, fmt.Sprintf(`mutation{sendContactMethodVerification(input:{contactMethodID:%q})}`, id))
		require.Empty(t, request.Errors)
		h.SMTP().ExpectMessage(address, "Verification")
		var code int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT code FROM user_verification_codes WHERE contact_method_id=$1 AND sent", id).Scan(&code))
		verified := h.GraphQLQueryUserT(t, owner, fmt.Sprintf(`mutation{verifyContactMethod(input:{contactMethodID:%q,code:%d})}`, id, code))
		require.Empty(t, verified.Errors)
	}
	// Advance the private PostgreSQL clock only after the browser has
	// completed the ordinary visibility and logout assertions.
	clock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var now time.Time
		if err := db.QueryRowContext(r.Context(), "SELECT pgmocktime.now()").Scan(&now); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		midnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
		before := midnight.Add(-12 * time.Second)
		if !before.After(now) {
			midnight = midnight.Add(24 * time.Hour)
			before = midnight.Add(-12 * time.Second)
		}
		_, err := db.ExecContext(r.Context(), `UPDATE pgmocktime.flux_capacitor
			SET ref_time=transaction_timestamp(), base_time=$1`, before)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		err = json.NewEncoder(w).Encode(map[string]any{
			"browserClock": before, "currentDate": before.Format(time.DateOnly), "nextDate": midnight.Format(time.DateOnly),
		})
		if err != nil {
			t.Error("send synthetic clock fixture:", err)
		}
	}))
	t.Cleanup(clock.Close)
	data, err := json.Marshal(map[string]any{
		"url":              h.URL(),
		"cookieName":       auth.CookieName,
		"platform":         h.GraphQLToken(h.UUID("directory-default-pa")),
		"owner":            h.GraphQLToken(owner),
		"reader":           h.GraphQLToken(h.UUID("directory-foreign")),
		"organizationName": name,
		"secondName":       secondName,
		"clockURL":         clock.URL,
		"addresses":        addresses,
	})
	require.NoError(t, err)
	require.NotEmpty(t, os.Getenv("DIRECTORY_CHROMIUM_EXECUTABLE"))
	cmd := exec.CommandContext(t.Context(), "node", "testdata/directory-browser.cjs")
	cmd.Stdin = bytes.NewReader(data)
	output, err := cmd.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
}
