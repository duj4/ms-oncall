package smoke

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/transport"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	"github.com/target/goalert/test/smoke/harness"
)

func TestCrossOrganizationDirectoryCommitUnknown(t *testing.T) {
	h := harness.NewHarness(t, directoryFixture, "")
	t.Cleanup(h.Close)
	primary := h.App().DB()
	var database string
	require.NoError(t, primary.QueryRowContext(t.Context(), "SELECT current_database()").Scan(&database))
	config, err := harness.ConnConfig(database)
	require.NoError(t, err)
	fault := &serviceAuditFaultConnector{base: stdlib.GetConnector(*config), mode: "commit_then_error"}
	independent := sql.OpenDB(fault)
	t.Cleanup(func() { require.NoError(t, independent.Close()) })

	human, err := executioncontext.NewHumanExecutionContextConstructor(h.App().OrganizationStore)
	require.NoError(t, err)
	second := &graphqlapp.App{DB: independent}
	server := handler.New(graphql2.NewExecutableSchema(graphql2.Config{Resolvers: second}))
	server.AddTransport(transport.POST{})
	signed := h.App().AuthHandler.WrapHandler(human.WrapHandler(graphqlapp.AdmitDirectoryHTTPPost(server)))
	cfg := h.Config()
	request := func(query string) (json.RawMessage, []json.RawMessage) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"query": query})
		require.NoError(t, err)
		req, err := lifecycleRequest(cfg.Context(t.Context()), h.URL(), http.MethodPost, "/api/graphql", h.GraphQLToken(h.UUID("admin-a")), string(body), false)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		signed.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var result struct {
			Data   json.RawMessage
			Errors []json.RawMessage
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
		return result.Data, result.Errors
	}
	data, failures := request(`mutation {setOnCallDirectoryPlatformSettings(enabled:true,allowedWorkDomains:["example.invalid"]){enabled revision}}`)
	require.NotEmpty(t, failures, "a lost commit acknowledgement is an error")
	require.NotContains(t, string(data), "\"enabled\":true")
	require.NotContains(t, string(failures[0]), "SYNTHETIC_ACK_SECRET")

	var committed int
	var unknown int
	require.NoError(t, primary.QueryRowContext(t.Context(), `
		SELECT count(*) FILTER (WHERE outcome='committed'), count(*) FILTER (WHERE outcome='commit_unknown' AND reason_code='commit_unconfirmed')
		FROM product_audit_events WHERE operation='on_call_directory.platform_update'`).Scan(&committed, &unknown))
	require.Equal(t, 1, committed)
	require.Equal(t, 1, unknown)
	require.EqualValues(t, 2, fault.begins.Load(), "the mutation must not be replayed")
	status := h.GraphQLQueryUserT(t, h.UUID("admin-a"), "{onCallDirectoryPlatformSettings{enabled revision}}")
	require.Empty(t, status.Errors)
	require.JSONEq(t, `{"onCallDirectoryPlatformSettings":{"enabled":true,"revision":2}}`, string(status.Data))
	data, failures = request("{onCallDirectoryPlatformSettings{enabled revision}}")
	require.Empty(t, failures)
	require.JSONEq(t, string(status.Data), string(data))

	// The legacy HTTP raw setter shares the config model with the operator
	// import path. A stale raw configuration cannot change this dedicated row.
	rawSet, err := lifecycleRequest(t.Context(), h.URL(), http.MethodPut, "/api/v2/config",
		h.GraphQLToken(h.UUID("admin-a")), `{"OnCallDirectory":{"Enabled":false,"AllowedWorkDomains":[]}}`, false)
	require.NoError(t, err)
	response, err := http.DefaultClient.Do(rawSet)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusNoContent, response.StatusCode)
	fresh := h.GraphQLQueryUserT(t, h.UUID("admin-a"), "{onCallDirectoryPlatformSettings{enabled revision allowedWorkDomains}}")
	require.Empty(t, fresh.Errors)
	require.JSONEq(t, `{"onCallDirectoryPlatformSettings":{"enabled":true,"revision":2,"allowedWorkDomains":["example.invalid"]}}`, string(fresh.Data))
}
