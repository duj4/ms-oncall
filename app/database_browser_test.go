package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/permission"
)

// Both roles must reach the current API, with the same authorization boundary
// as the admin page. Validation must reject old operations before execution.
func TestDatabaseRetirementBrowser(t *testing.T) {
	h := newCalendarPolicyRuntime(t)
	ctx, cancel := context.WithTimeout(permission.SystemContext(t.Context(), "RetiredDatabaseControls"), 90*time.Second)
	defer cancel()
	snapshot := func() string {
		var state string
		require.NoError(t, h.pool.QueryRow(ctx, `SELECT (SELECT md5(coalesce(jsonb_agg(c ORDER BY id)::text,'')) FROM config c)
 WHERE to_regclass('public.switchover_state') IS NULL AND to_regclass('public.switchover_log') IS NULL
 AND to_regtype('public.enum_switchover_state') IS NULL`).Scan(&state))
		return state
	}
	before := snapshot()
	input := map[string]string{"url": h.app.URL(), "cookieName": auth.CookieName}
	for role, id := range map[string]string{"admin": h.admin, "user": h.users[0]} {
		public := h.query(id, "{config{id}}")
		require.Empty(t, public.Errors)
		require.NotEmpty(t, public.Data["config"])
		all := h.query(id, "{config(all:true){id}}")
		if role == "admin" {
			require.Empty(t, all.Errors)
			require.Greater(t, len(all.Data["config"]), len(public.Data["config"]))
		} else {
			require.NotEmpty(t, all.Errors)
			require.Empty(t, all.Data["config"])
		}
		for _, q := range []string{"{swoStatus{state}}", "mutation {swoAction(action:reset)}", "mutation {swoAction(action:execute)}"} {
			payload, err := json.Marshal(map[string]string{"query": q})
			require.NoError(t, err)
			status, body := h.request(id, http.MethodPost, "/api/graphql", "application/json", payload)
			require.Equal(t, http.StatusUnprocessableEntity, status)
			require.Contains(t, string(body), "Cannot query field")
			require.Contains(t, string(body), "swo")
		}
		token, err := h.app.AuthHandler.CreateSession(ctx, "RetiredDatabaseControls", id)
		require.NoError(t, err)
		input[role], err = token.Encode(h.app.SessionKeyring.Sign)
		require.NoError(t, err)
	}
	payload, err := json.Marshal(input)
	require.NoError(t, err)
	browser := exec.CommandContext(ctx, "node", "testdata/database-retirement-browser.ts")
	browser.Stdin = bytes.NewReader(payload)
	output, err := browser.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
	require.Contains(t, string(output), "Both roles checked")
	require.Equal(t, before, snapshot())
}
