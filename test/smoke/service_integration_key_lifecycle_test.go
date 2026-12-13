package smoke

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/smtp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth/authtoken"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/test/smoke/harness"
)

const keyLifecycleFields = "createdAt expiresAt revokedAt status remainingSeconds lastUsedAt"
const keyLifecycleDay = 24 * time.Hour

type lifecycleKey struct {
	ID         string
	Credential string
	Lifecycle  struct {
		CreatedAt        time.Time
		ExpiresAt        time.Time
		RevokedAt        *time.Time
		LastUsedAt       *time.Time
		Status           string
		RemainingSeconds int
	}
}

type keyLifecycleFixture struct {
	h     *harness.Harness
	start time.Time
}

func newKeyLifecycleFixture(t *testing.T, before ...beforeEnginePause) keyLifecycleFixture {
	t.Helper()
	h := integrationKeyOrganizationHarness(t, before...)
	ikSetAuthority(t, h, "ORG_ADMIN", false)
	f := keyLifecycleFixture{h: h, start: time.Now().UTC().Truncate(time.Minute)}
	db := h.App().DB()
	_, err := db.ExecContext(t.Context(), "CREATE TABLE test_integration_key_clock (decision_at timestamptz NOT NULL)")
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), "INSERT INTO test_integration_key_clock VALUES ($1)", f.start)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `
		CREATE OR REPLACE FUNCTION integration_key_clock() RETURNS timestamptz
		LANGUAGE sql VOLATILE SET search_path = pg_catalog
		AS 'SELECT decision_at FROM public.test_integration_key_clock'`)
	require.NoError(t, err)
	return f
}

func (f keyLifecycleFixture) setClock(t *testing.T, decision time.Time) {
	t.Helper()
	_, err := f.h.App().DB().ExecContext(t.Context(), "UPDATE test_integration_key_clock SET decision_at=$1", decision)
	require.NoError(t, err)
}

func (f keyLifecycleFixture) query(t *testing.T, query string) *stepOrganizationResponse {
	t.Helper()
	return stepOrganizationQuery(t, f.h, query)
}

func (f keyLifecycleFixture) issue(t *testing.T, name, kind, lifetime string) lifecycleKey {
	t.Helper()
	response := f.query(t, fmt.Sprintf(`mutation {
		createIntegrationKey(input:{name:%q,type:%s,serviceID:%q%s}) {id lifecycle{%s}}
	}`, name, kind, f.h.UUID("service-a"), lifetime, keyLifecycleFields))
	require.Empty(t, response.Errors)
	var data struct{ CreateIntegrationKey lifecycleKey }
	require.NoError(t, json.Unmarshal(response.Data, &data))
	require.NotEmpty(t, data.CreateIntegrationKey.ID)
	require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(),
		"SELECT id FROM integration_keys WHERE audit_resource_id=$1", data.CreateIntegrationKey.ID).Scan(&data.CreateIntegrationKey.Credential))
	require.NotEqual(t, data.CreateIntegrationKey.ID, data.CreateIntegrationKey.Credential)
	return data.CreateIntegrationKey
}

func (f keyLifecycleFixture) load(t *testing.T, id string) lifecycleKey {
	t.Helper()
	response := f.query(t, fmt.Sprintf(`{integrationKey(id:%q){id lifecycle{%s}}}`, id, keyLifecycleFields))
	require.Empty(t, response.Errors)
	var data struct{ IntegrationKey lifecycleKey }
	require.NoError(t, json.Unmarshal(response.Data, &data))
	require.Equal(t, id, data.IntegrationKey.ID)
	require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(),
		"SELECT id FROM integration_keys WHERE audit_resource_id=$1", id).Scan(&data.IntegrationKey.Credential))
	return data.IntegrationKey
}

func (f keyLifecycleFixture) revoke(t *testing.T, id string) *stepOrganizationResponse {
	t.Helper()
	return f.query(t, fmt.Sprintf(`mutation {revokeIntegrationKey(id:%q)}`, id))
}

func (f keyLifecycleFixture) http(t *testing.T, route, token, summary string, status int) {
	t.Helper()
	lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, route, token,
		fmt.Sprintf(`{"summary":%q, "dedup":%q}`, summary, summary), true).requireCode(t, status)
}

func (f keyLifecycleFixture) expectAlert(t *testing.T, summary string, count int) {
	t.Helper()
	var found int
	require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(), "SELECT count(*) FROM alerts WHERE service_id=$1 AND summary=$2", f.h.UUID("service-a"), summary).Scan(&found))
	require.Equal(t, count, found)
}

func TestServiceIntegrationKeyLifecycleHTTP(t *testing.T) {
	f := newKeyLifecycleFixture(t, waitForInitialScan)
	const generic = "/api/v2/generic/incoming"
	a := f.issue(t, "Lifecycle original", "generic", "")
	b := f.issue(t, "Lifecycle replacement", "generic", ",lifetimeDays:180")
	require.Equal(t, f.start, a.Lifecycle.CreatedAt)
	require.Equal(t, f.start.Add(90*keyLifecycleDay), a.Lifecycle.ExpiresAt)
	require.Equal(t, f.start.Add(180*keyLifecycleDay), b.Lifecycle.ExpiresAt)
	require.Equal(t, "active", a.Lifecycle.Status)
	require.Nil(t, a.Lifecycle.LastUsedAt)
	require.Equal(t, a, f.load(t, a.ID))
	for _, invalid := range []string{"0", "-1", "181"} {
		require.NotEmpty(t, f.query(t, fmt.Sprintf(`mutation {createIntegrationKey(input:{name:"Invalid",type:generic,serviceID:%q,lifetimeDays:%s}){id}}`, f.h.UUID("service-a"), invalid)).Errors)
		require.NotEmpty(t, f.query(t, fmt.Sprintf(`mutation {createService(input:{name:"Invalid nested",escalationPolicyID:%q,newIntegrationKeys:[{name:"Invalid",type:generic,lifetimeDays:%s}]}){id}}`, f.h.UUID("policy-a"), invalid)).Errors)
	}
	for _, invalid := range []string{"2.5", "NEVER"} {
		body, err := json.Marshal(map[string]string{
			"query": fmt.Sprintf(`mutation {createIntegrationKey(input:{name:"Invalid",type:generic,serviceID:%q,lifetimeDays:%s}){id}}`, f.h.UUID("service-a"), invalid),
		})
		require.NoError(t, err)
		lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, "/api/graphql", f.h.GraphQLToken(f.h.UUID("user-a")), string(body), true).requireCode(t, http.StatusUnprocessableEntity)
	}
	nested := f.query(t, fmt.Sprintf(`mutation {createService(input:{name:"Valid nested",escalationPolicyID:%q,newIntegrationKeys:[{name:"Nested",type:generic,lifetimeDays:180}]}){integrationKeys{lifecycle{expiresAt}}}}`, f.h.UUID("policy-a")))
	require.Empty(t, nested.Errors)
	require.Contains(t, string(nested.Data), b.Lifecycle.ExpiresAt.Format(time.RFC3339))
	require.Zero(t, sd8Scalar(t, f.h, "SELECT count(*) FROM services WHERE name='Invalid nested'"))

	f.http(t, generic, a.Credential, "Original accepted", http.StatusNoContent)
	f.http(t, generic, b.Credential, "Replacement accepted", http.StatusNoContent)
	f.http(t, generic, a.ID, "Management ID refused", http.StatusUnauthorized)
	f.expectAlert(t, "Management ID refused", 0)
	f.expectAlert(t, "Original accepted", 1)
	f.expectAlert(t, "Replacement accepted", 1)
	require.Equal(t, a, f.load(t, a.ID))

	expiry := a.Lifecycle.ExpiresAt
	f.setClock(t, expiry.Add(-14*keyLifecycleDay-time.Microsecond))
	require.Equal(t, "active", f.load(t, a.ID).Lifecycle.Status)
	f.setClock(t, expiry.Add(-14*keyLifecycleDay))
	require.Equal(t, "expiring", f.load(t, a.ID).Lifecycle.Status)
	f.setClock(t, expiry.Add(-time.Microsecond))
	require.Equal(t, 1, f.load(t, a.ID).Lifecycle.RemainingSeconds)
	f.http(t, "/v1/api/alerts", a.Credential, "Last microsecond", http.StatusNoContent)
	f.setClock(t, expiry)
	require.Equal(t, "expired", f.load(t, a.ID).Lifecycle.Status)
	f.http(t, generic, a.Credential, "Expired rejected", http.StatusUnauthorized)
	f.expectAlert(t, "Expired rejected", 0)

	old := f.issue(t, "Early revocation", "generic", "")
	independent, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, independent.Close()) })
	other := integrationkey.NewStore(independent)
	source := authtoken.Token{ID: uuid.MustParse(old.Credential)}
	authorized, err := other.Authorize(t.Context(), source, integrationkey.TypeGeneric)
	require.NoError(t, err)
	require.Equal(t, f.h.UUID("service-a"), permission.ServiceID(authorized))

	// A failed audit write must roll back the revocation.
	_, err = f.h.App().DB().ExecContext(t.Context(), `
		CREATE FUNCTION test_revoke_failure() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.operation='integration_key.revoke' AND NEW.outcome='committed'
			THEN RAISE EXCEPTION 'synthetic revocation audit failure'; END IF;
			RETURN NEW; END $$;
		CREATE TRIGGER test_revoke_failure BEFORE INSERT ON product_audit_events
		FOR EACH ROW EXECUTE FUNCTION test_revoke_failure()`)
	require.NoError(t, err)
	waitAuditFailure := f.h.ExpectBackendError("product audit persistence unavailable")
	require.NotEmpty(t, f.revoke(t, old.ID).Errors)
	waitAuditFailure()
	_, err = f.h.App().DB().ExecContext(t.Context(), "DROP TRIGGER test_revoke_failure ON product_audit_events")
	require.NoError(t, err)
	f.http(t, generic, old.Credential, "Rollback keeps original valid", http.StatusNoContent)

	// Two callers may race, with exactly one committed audit fact.
	requestBody, err := json.Marshal(map[string]string{
		"query": fmt.Sprintf(`mutation {revokeIntegrationKey(id:%q)}`, old.ID),
	})
	require.NoError(t, err)
	humanToken := f.h.GraphQLToken(f.h.UUID("user-a"))
	endpoint := f.h.URL()
	results := make(chan lifecycleReply, 2)
	for range 2 {
		go func() {
			results <- lifecycleHTTP(t.Context(), endpoint, http.MethodPost, "/api/graphql", humanToken, string(requestBody), true)
		}()
	}
	for range 2 {
		response := (<-results).requireCode(t, http.StatusOK)
		var reply stepOrganizationResponse
		require.NoError(t, json.Unmarshal(response.body, &reply))
		require.Empty(t, reply.Errors)
		require.JSONEq(t, `{"revokeIntegrationKey":true}`, string(reply.Data))
	}
	require.Equal(t, int64(1), sd8Scalar(t, f.h, `SELECT count(*) FROM product_audit_events
		WHERE operation='integration_key.revoke' AND outcome='committed'
		AND target_id=$1`, old.ID))
	require.Equal(t, "revoked", f.load(t, old.ID).Lifecycle.Status)
	require.Equal(t, b.Lifecycle.ExpiresAt, f.load(t, b.ID).Lifecycle.ExpiresAt)
	_, err = other.Authorize(t.Context(), source, integrationkey.TypeGeneric)
	require.True(t, permission.IsPermissionError(err))
	f.http(t, generic, old.Credential, "Revoked rejected", http.StatusUnauthorized)
	f.http(t, generic, b.Credential, "Replacement unaffected", http.StatusNoContent)
	f.expectAlert(t, "Revoked rejected", 0)
	require.NotEmpty(t, f.revoke(t, f.h.UUID("generic-b")).Errors)

	page := f.query(t, `{integrationKeys(input:{first:1}){nodes{id} pageInfo{endCursor hasNextPage}}}`)
	require.Empty(t, page.Errors)
	var list struct {
		IntegrationKeys struct {
			Nodes    []struct{ ID string }
			PageInfo struct {
				EndCursor   string
				HasNextPage bool
			}
		}
	}
	require.NoError(t, json.Unmarshal(page.Data, &list))
	require.Equal(t, "integration-key-v1:"+list.IntegrationKeys.Nodes[0].ID, list.IntegrationKeys.PageInfo.EndCursor)
	require.NotContains(t, list.IntegrationKeys.PageInfo.EndCursor, a.Credential)
	require.True(t, list.IntegrationKeys.PageInfo.HasNextPage)
	next := f.query(t, fmt.Sprintf(`{integrationKeys(input:{first:1,after:%q}){nodes{id}}}`, list.IntegrationKeys.PageInfo.EndCursor))
	require.Empty(t, next.Errors)
	require.NotContains(t, string(next.Data), list.IntegrationKeys.Nodes[0].ID)

	ikSetAuthority(t, f.h, "ORG_MEMBER", false)
	ikRequireDenied(t, f.h, fmt.Sprintf(`{integrationKey(id:%q){lifecycle{%s}}}`, a.ID, keyLifecycleFields))
	ikRequireDenied(t, f.h, fmt.Sprintf(`mutation {revokeIntegrationKey(id:%q)}`, b.ID))
	t.Run("audit_after_denial", func(t *testing.T) {
		require.Equal(t, int64(1), sd8Scalar(t, f.h, "SELECT count(*) FROM product_audit_events WHERE operation='integration_key.revoke' AND outcome='committed' AND target_id=$1", old.ID))
		require.Zero(t, sd8Scalar(t, f.h, "SELECT count(*) FROM product_audit_events WHERE operation='integration_key.revoke' AND outcome='committed' AND target_id=$1", b.ID))
	})
}

func TestServiceIntegrationKeyLifecycleSMTP(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	key := f.issue(t, "SMTP lifecycle", "email", ",lifetimeDays:1")
	to := key.Credential + "@" + f.h.Config().EmailIngressDomain()
	f.h.SendMail("sender@example.invalid", to, "SMTP key accepted", "synthetic")
	f.expectAlert(t, "SMTP key accepted", 1)
	f.setClock(t, key.Lifecycle.ExpiresAt)
	err := smtp.SendMail(f.h.App().SMTPAddr(), nil, "sender@example.invalid", []string{to}, []byte("Subject: Expired SMTP key\r\n\r\nsynthetic\r\n"))
	require.Error(t, err)
	f.expectAlert(t, "Expired SMTP key", 0)
}
