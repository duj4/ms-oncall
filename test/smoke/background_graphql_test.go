package smoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/log"
)

func TestApplicationSingleResponse(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	h := f.h
	token := h.GraphQLToken(h.UUID("user-a"))
	query := `query Fields($show:Boolean!) { user { ...Fields @defer ... @defer(if:true) { name @include(if:$show) } } }
 fragment Fields on User { id ... @defer { hidden:name @skip(if:true) } }`
	body := map[string]any{"query": query, "extensions": map[string]any{"persistedQuery": map[string]any{"version": 1, "sha256Hash": fmt.Sprintf("%x", sha256.Sum256([]byte(query)))}}}
	verify := func(r *stepOrganizationResponse, show bool) {
		t.Helper()
		require.Empty(t, r.Errors)
		var data struct{ User map[string]string }
		require.NoError(t, json.Unmarshal(r.Data, &data))
		require.Equal(t, h.UUID("user-a"), data.User["id"])
		require.Equal(t, show, data.User["name"] != "")
		require.NotContains(t, data.User, "hidden")
	}
	for _, show := range []bool{true, false, true} {
		body["variables"] = map[string]bool{"show": show}
		verify(stepOrganizationPost(t, h, body, token, false), show)
		delete(body, "query") // same validated document, APQ lookup only
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	body["query"] = query
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	require.NoError(t, w.WriteField("operations", string(raw)))
	require.NoError(t, w.WriteField("map", "{}"))
	require.NoError(t, w.Close())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL()+"/api/graphql", &buf)
	require.NoError(t, err)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	// Ordinary session authentication has already called ParseMultipartForm.
	// The transport rejects this body before executing any selections.
	require.Equal(t, http.StatusUnprocessableEntity, res.StatusCode)
	var failure struct{ Errors []struct{ Message string } }
	require.NoError(t, json.NewDecoder(res.Body).Decode(&failure))
	require.Len(t, failure.Errors, 1)
	require.Equal(t, "failed to parse multipart form", failure.Errors[0].Message)
	mutation := fmt.Sprintf(`mutation {createService(input:{name:"Single response",escalationPolicyID:%q}){... @defer {id name}}}`, h.UUID("policy-a"))
	r := f.query(t, mutation)
	require.Empty(t, r.Errors)
	var result struct{ CreateService struct{ ID, Name string } }
	require.NoError(t, json.Unmarshal(r.Data, &result))
	require.Equal(t, "Single response", result.CreateService.Name)
	require.NotEmpty(t, result.CreateService.ID)
	var count int
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), "select count(*) from services where name='Single response'").Scan(&count))
	require.Equal(t, 1, count)
	t.Log("query, two APQ replays, multipart rejected before execution, named and inline fragments, conditional fields, one durable mutation")
}

func TestApplicationPartialStartup(t *testing.T) {
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	p := h.LifecyclePool(nil)
	defer p.Close()
	c := app.Defaults()
	c.APIOnly = true
	c.ListenAddr = "127.0.0.1:0"
	c.SMTPListenAddr = "127.0.0.1:0"
	c.SMTPListenAddrTLS = "127.0.0.1:0"
	c.TLSConfigSMTP = nil
	c.LegacyLogger = log.NewLogger()
	c.LegacyLogger.SetOutput(io.Discard)
	c.Logger = slog.New(slog.DiscardHandler)
	a, err := app.NewApp(t.Context(), c, p)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	err = a.RunWithStartupContext(context.Background(), ctx)
	stopErr := a.Shutdown(ctx)
	if ctx.Err() != nil {
		t.Error("partial startup drain timed out")
		<-a.ShutdownDone()
	}
	require.ErrorContains(t, err, "TLS listener requires")
	require.NoError(t, stopErr)
	receiveBackground(t, a.ShutdownDone(), time.Second)
	require.NoError(t, a.Shutdown(ctx))
	require.Error(t, a.DB().PingContext(ctx))
	u, err := url.Parse(a.URL())
	require.NoError(t, err)
	require.NotEmpty(t, a.SMTPAddr())
	noAdmission(t, a.SMTPAddr())
	noAdmission(t, u.Host)
	t.Log("TLS setup failed after HTTP and SMTP bound, both sockets and DB closed, repeated shutdown joined")
}
