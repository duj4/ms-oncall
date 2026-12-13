package smoke

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/test/smoke/harness"
)

type personalFixture struct {
	*s2Fixture
	now time.Time
}

type personalReceipt struct {
	Key struct {
		ID        string
		CreatedAt time.Time
		ExpiresAt time.Time
		Status    string
	}
	Token string
}

type personalResult struct {
	status, errors int
	data           map[string]json.RawMessage
	raw            []byte
	cacheControl   string
}

func newPersonalFixture(t *testing.T, before ...beforeEnginePause) personalFixture {
	t.Helper()
	harness.RequireDatabase(t)
	return personalWithClock(t, globalOrganizationFixtureWithFlags(t, nil, before...))
}

func personalWithClock(t *testing.T, fixture *s2Fixture) personalFixture {
	t.Helper()
	f := personalFixture{fixture, time.Now().UTC().Truncate(time.Minute)}
	s2Exec(t, f.s2Fixture, `CREATE TABLE personal_key_test_clock (decision_at timestamptz NOT NULL)`)
	s2Exec(t, f.s2Fixture, `INSERT INTO personal_key_test_clock VALUES ($1)`, f.now)
	s2Exec(t, f.s2Fixture, `CREATE OR REPLACE FUNCTION public.personal_key_clock() RETURNS timestamptz
		LANGUAGE sql VOLATILE SET search_path=pg_catalog AS 'SELECT decision_at FROM public.personal_key_test_clock'`)
	return f
}

func personalCall(t *testing.T, f personalFixture, route, bearer, query string, vars any, configure func(*http.Request)) personalResult {
	t.Helper()
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	require.NoError(t, err)
	req, err := lifecycleRequest(t.Context(), f.h.URL(), http.MethodPost, route, bearer, string(body), true)
	if err != nil {
		t.Fatal("construct synthetic GraphQL request")
	}
	if bearer == "" {
		req.Header.Del("Authorization")
	}
	if configure != nil {
		configure(req)
	}
	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req)
	if err != nil {
		t.Fatal("synthetic GraphQL request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	result := personalResult{status: resp.StatusCode, cacheControl: resp.Header.Get("Cache-Control")}
	result.raw, err = io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal("read synthetic GraphQL response")
	}
	var gql struct {
		Data   map[string]json.RawMessage
		Errors []json.RawMessage
	}
	if result.status == http.StatusOK || result.status == http.StatusUnprocessableEntity {
		if json.Unmarshal(result.raw, &gql) != nil {
			t.Fatal("decode synthetic GraphQL response")
		}
	}
	result.data, result.errors = gql.Data, len(gql.Errors)
	return result
}

func (f personalFixture) gql(t *testing.T, bearer, query string) personalResult {
	t.Helper()
	return personalCall(t, f, "/api/graphql", bearer, query, nil, nil)
}

func (f personalFixture) human(t *testing.T, actor, query string) personalResult {
	t.Helper()
	return personalCall(t, f, "/api/graphql", "", query, nil, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: f.tokens[actor]})
	})
}

func (r personalResult) requireOK(t *testing.T, field string) {
	t.Helper()
	require.Equal(t, http.StatusOK, r.status)
	require.Zero(t, r.errors)
	require.Contains(t, r.data, field)
	require.NotEqual(t, "null", string(r.data[field]))
}

func (f personalFixture) issue(t *testing.T, actor string, days *int) personalReceipt {
	t.Helper()
	r := personalCall(t, f, "/api/graphql", "", `mutation($days:Int){createPersonalKey(name:"Synthetic CI key",lifetimeDays:$days){
		key{id createdAt expiresAt status} token }}`, map[string]any{"days": days}, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: f.tokens[actor]})
	})
	require.Equal(t, http.StatusOK, r.status)
	require.Zero(t, r.errors)
	require.Equal(t, "no-store", r.cacheControl)
	var result personalReceipt
	if json.Unmarshal(r.data["createPersonalKey"], &result) != nil || result.Token == "" || result.Key.ID == "" {
		t.Fatal("one-time receipt is unavailable")
	}
	return result
}

func TestPersonalGraphQLKeyLifecycle(t *testing.T) {
	f := newPersonalFixture(t)
	original := f.issue(t, "om", nil)
	one := 1
	replacement := f.issue(t, "om", &one)
	require.Equal(t, 90*24*time.Hour, original.Key.ExpiresAt.Sub(original.Key.CreatedAt))
	require.Equal(t, 24*time.Hour, replacement.Key.ExpiresAt.Sub(replacement.Key.CreatedAt))
	require.Equal(t, "EXPIRING", replacement.Key.Status)
	require.NotEqual(t, original.Key.ID, replacement.Key.ID)
	if original.Token == replacement.Token {
		t.Fatal("replacement token was reused")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(original.Token, "msopk1_"))
	if err != nil || len(raw) != 32 {
		t.Fatal("credential format does not encode 256 bits")
	}
	defer clear(raw)
	digest := sha256.Sum256(raw)
	require.Equal(t, "true", s2Scalar(t, f.s2Fixture, `SELECT (token_digest=$2)::text FROM personal_graphql_api_keys WHERE id=$1`, original.Key.ID, digest[:]))
	for _, days := range []string{"0", "181", "-1", "1.5"} {
		r := f.human(t, "om", `mutation{createPersonalKey(name:"Invalid",lifetimeDays:`+days+`){key{id}}}`)
		require.True(t, r.errors > 0 || r.status == http.StatusUnprocessableEntity)
	}
	maximum := 180
	max := f.issue(t, "om", &maximum)
	require.Equal(t, 180*24*time.Hour, max.Key.ExpiresAt.Sub(max.Key.CreatedAt))
	f.gql(t, original.Token, `{user{id}}`).requireOK(t, "user")
	personalCall(t, f, "/v1/graphql2", original.Token, `{services{nodes{id}}}`, nil, nil).requireOK(t, "services")
	r := f.gql(t, original.Token, fmt.Sprintf(`mutation{updateUser(input:{id:%q,name:"Synthetic key user"})}`, f.h.UUID("om")))
	r.requireOK(t, "updateUser")
	require.Equal(t, "true", string(r.data["updateUser"]))
	require.Equal(t, "true", s2Scalar(t, f.s2Fixture, `SELECT EXISTS(SELECT FROM product_audit_events WHERE operation='user.update'
		AND actor_kind='machine' AND actor_id=$1 AND represented_human_id=$2)::text`, original.Key.ID, f.h.UUID("om")))
	list := f.human(t, "om", `{personalKeys{id name createdAt expiresAt remainingSeconds status lastUsedAt revokedAt}}`)
	list.requireOK(t, "personalKeys")
	if strings.Contains(string(list.raw), original.Token) || strings.Contains(string(list.raw), replacement.Token) {
		t.Fatal("list disclosed credential material")
	}
	require.Positive(t, f.gql(t, original.Token, `{personalKeys{id}}`).errors)
	verifyDenied := func(token string, configure func(*http.Request)) {
		t.Helper()
		got := personalCall(t, f, "/api/graphql", token, `{user{id}}`, nil, configure)
		require.Equal(t, http.StatusUnauthorized, got.status)
	}
	verifyDenied("msopk1_invalid", func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: f.tokens["om"]})
	})
	verifyDenied(original.Token, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: f.tokens["om"]})
	})
	verifyDenied("", func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: original.Token})
	})
	verifyDenied(original.Token, func(req *http.Request) { req.Header.Add("Authorization", "Bearer "+f.tokens["om"]) })
	verifyDenied(original.Token, func(req *http.Request) { req.URL.RawQuery = url.Values{"token": []string{f.tokens["om"]}}.Encode() })
	verifyDenied("", func(req *http.Request) { req.URL.RawQuery = url.Values{"token": []string{original.Token}}.Encode() })
	verifyDenied("", func(req *http.Request) { req.SetBasicAuth("synthetic", original.Token) })
	verifyDenied("msopk1_"+base64.RawURLEncoding.EncodeToString(make([]byte, 32)), nil)
	verifyDenied("", func(req *http.Request) {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Body = io.NopCloser(strings.NewReader(url.Values{"token": {original.Token}}.Encode()))
		req.ContentLength = -1
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: f.tokens["om"]})
	})
	personalCall(t, f, "/api/graphql", original.Token, `{user{id}}`, nil, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: "ui_preferences", Value: "synthetic"})
	}).requireOK(t, "user")
	if !t.Run("credential_boundary", func(t *testing.T) {
		require.Equal(t, http.StatusUnauthorized, personalCall(t, f, "/api/v2/identity/session/rotate", original.Token, `{user{id}}`, nil, nil).status)
		require.Equal(t, http.StatusUnauthorized, f.gql(t, replacement.Key.ID, `{user{id}}`).status)
		require.Equal(t, http.StatusUnauthorized, f.gql(t, "eyJhbGciOiJIUzI1NiJ9.e30.c3ludGhldGlj", `{user{id}}`).status)
	}) {
		return
	}

	s2Exec(t, f.s2Fixture, `UPDATE personal_key_test_clock SET decision_at=$1`, original.Key.ExpiresAt.Add(-14*24*time.Hour))
	r = f.human(t, "om", fmt.Sprintf(`{personalKey(id:%q){status}}`, original.Key.ID))
	r.requireOK(t, "personalKey")
	require.Contains(t, string(r.data["personalKey"]), "EXPIRING")
	s2Exec(t, f.s2Fixture, `UPDATE personal_key_test_clock SET decision_at=$1`, original.Key.ExpiresAt.Add(-time.Microsecond))
	r = f.gql(t, original.Token, `{user{id}}`)
	require.Equal(t, http.StatusOK, r.status)
	r.requireOK(t, "user")
	s2Exec(t, f.s2Fixture, `UPDATE personal_key_test_clock SET decision_at=$1`, original.Key.ExpiresAt)
	verifyDenied(original.Token, nil)

	r = f.human(t, "om", fmt.Sprintf(`mutation{revokePersonalKey(id:%q)}`, replacement.Key.ID))
	r.requireOK(t, "revokePersonalKey")
	r = f.human(t, "om", fmt.Sprintf(`mutation{revokePersonalKey(id:%q)}`, replacement.Key.ID))
	r.requireOK(t, "revokePersonalKey")
	require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
		WHERE operation='personal_key.revoke' AND target_id=$1`, replacement.Key.ID))
}

func (r personalResult) requireDenied(t *testing.T) {
	t.Helper()
	require.Equal(t, http.StatusOK, r.status)
	require.Positive(t, r.errors)
}

func personalAlert(t *testing.T, f personalFixture, member personalReceipt) {
	t.Helper()
	var home, foreign int
	db := f.h.App().DB()
	require.NoError(t, db.QueryRowContext(t.Context(), `INSERT INTO alerts(service_id,summary,dedup_key)
		VALUES($1,'Personal Key alert A','user:1:personal-a') RETURNING id`, f.h.UUID("svc-a")).Scan(&home))
	require.NoError(t, db.QueryRowContext(t.Context(), `INSERT INTO alerts(service_id,summary,dedup_key)
		VALUES($1,'Personal Key alert B','user:1:personal-b') RETURNING id`, f.h.UUID("svc-b")).Scan(&foreign))
	for _, op := range []string{
		fmt.Sprintf(`mutation{updateAlertsByService(input:{serviceID:%q,newStatus:StatusAcknowledged})}`, f.h.UUID("svc-a")),
	} {
		f.gql(t, member.Token, op).requireDenied(t)
	}
	require.Equal(t, "triggered", s2Scalar(t, f.s2Fixture, "SELECT status::text FROM alerts WHERE id=$1", home))
	outside := f.gql(t, member.Token, fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d],newStatus:StatusAcknowledged}){id}}`, foreign))
	require.Equal(t, http.StatusOK, outside.status)
	require.Zero(t, outside.errors)
	require.Contains(t, outside.data, "updateAlerts")
	require.Contains(t, []string{"null", "[]"}, string(outside.data["updateAlerts"]))
	require.Equal(t, "triggered", s2Scalar(t, f.s2Fixture, "SELECT status::text FROM alerts WHERE id=$1", foreign))
	for _, change := range []struct{ selector, state, operation string }{
		{"StatusAcknowledged", "active", "alert.acknowledge"},
		{"StatusClosed", "closed", "alert.close"},
	} {
		got := f.gql(t, member.Token, fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d],newStatus:%s}){alertID status}}`, home, change.selector))
		got.requireOK(t, "updateAlerts")
		require.JSONEq(t, fmt.Sprintf(`[{"alertID":%d,"status":%q}]`, home, change.selector), string(got.data["updateAlerts"]))
		require.Equal(t, change.state, s2Scalar(t, f.s2Fixture, "SELECT status::text FROM alerts WHERE id=$1", home))
		require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM alert_logs WHERE alert_id=$1
			AND product_audit->>'operation'=$2 AND product_audit->>'actor_kind'='machine'
			AND product_audit->>'actor_id'=$3 AND product_audit->>'represented_human_id'=$4
			AND sub_user_id IS NULL`, home, change.operation, member.Key.ID, f.h.UUID("om")))
	}
}

func personalCMNRDeletion(t *testing.T, f personalFixture, actor personalReceipt) {
	t.Helper()
	for _, batch := range []struct {
		kind, targetType, table string
		ids                     []string
	}{
		{"notificationRule", "NOTIFICATION_RULE", "user_notification_rules", []string{f.h.UUID("nr-om"), f.h.UUID("nr-b")}},
		{"contactMethod", "CONTACT_METHOD", "user_contact_methods", []string{f.h.UUID("cm-om"), f.h.UUID("cm-b")}},
	} {
		preview := fmt.Sprintf(`{deletionPreview(input:{operation:DELETE_RESOURCES,targets:[{type:%s,id:%q},{type:%s,id:%q}]},first:100){complete canProceed requiresConfirmation impactVersion}}`, batch.targetType, batch.ids[0], batch.targetType, batch.ids[1])
		result := f.gql(t, actor.Token, preview)
		result.requireOK(t, "deletionPreview")
		var plan graphql2.DeletionPreview
		require.NoError(t, json.Unmarshal(result.data["deletionPreview"], &plan))
		require.True(t, plan.Complete)
		require.True(t, plan.CanProceed)
		require.NotEmpty(t, plan.ImpactVersion)
		request := nativeWithConfirmation(nativeDelete(batch.kind, batch.ids...), plan.ImpactVersion)
		s2Exec(t, f.s2Fixture, `CREATE FUNCTION personal_test_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN IF NEW.record_kind='success_witness' AND NEW.root_id='`+batch.ids[1]+`'::uuid THEN RAISE EXCEPTION 'synthetic audit failure'; END IF;
			RETURN NEW; END $$;
			CREATE TRIGGER personal_test_fail_audit BEFORE INSERT ON user_cmnr_delete_audit_events
			FOR EACH ROW EXECUTE FUNCTION personal_test_fail_audit()`)
		expectedLog := f.h.ExpectBackendError("GraphQL operation failed")
		f.gql(t, actor.Token, request).requireDenied(t)
		expectedLog()
		require.Equal(t, "2", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM `+batch.table+` WHERE id IN ($1,$2)`, batch.ids[0], batch.ids[1]))
		require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM user_cmnr_delete_audit_events
			WHERE record_kind='success_witness' AND root_id IN ($1,$2)`, batch.ids[0], batch.ids[1]))
		s2Exec(t, f.s2Fixture, `DROP TRIGGER personal_test_fail_audit ON user_cmnr_delete_audit_events; DROP FUNCTION personal_test_fail_audit()`)
		f.gql(t, actor.Token, request).requireOK(t, "deleteAll")
		require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM `+batch.table+` WHERE id IN ($1,$2)`, batch.ids[0], batch.ids[1]))
		require.Equal(t, "2", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM user_cmnr_delete_audit_events
			WHERE record_kind='success_witness' AND actor_kind='machine' AND actor_id=$1 AND represented_human_id=$2
			AND root_id IN ($3,$4)`, actor.Key.ID, f.h.UUID("pd0"), batch.ids[0], batch.ids[1]))
	}
}

func TestPersonalGraphQLKeyAuthority(t *testing.T) {
	f := newPersonalFixture(t)
	member := f.issue(t, "om", nil)
	admin := f.issue(t, "oa", nil)
	foreign := f.issue(t, "ba", nil)
	platform := f.issue(t, "pd0", nil)
	q := `{currentOrganizationContext{userID isPlatformAdmin}}`
	f.gql(t, platform.Token, q).requireOK(t, "currentOrganizationContext")
	s2Exec(t, f.s2Fixture, `UPDATE user_organization_assignments SET mapping_outcome='MULTIPLE',matched_count=2,authoritative_evaluated_at=authoritative_evaluated_at+interval '1 microsecond' WHERE user_id=$1`, f.h.UUID("pd0"))
	f.gql(t, platform.Token, q).requireOK(t, "currentOrganizationContext")

	r := f.gql(t, member.Token, fmt.Sprintf(`{own:userContactMethod(id:%q){value formattedValue}
		other:userContactMethod(id:%q){value formattedValue}}`, f.h.UUID("cm-om"), f.h.UUID("cm-aowner")))
	r.requireOK(t, "own")
	require.Contains(t, string(r.data["own"]), "om@example.invalid")
	require.NotContains(t, string(r.data["other"]), "aowner@example.invalid")
	r = f.human(t, "oa", fmt.Sprintf(`{memberPersonalKeys(userID:%q){id createdAt expiresAt status}}`, f.h.UUID("om")))
	r.requireOK(t, "memberPersonalKeys")
	require.Contains(t, string(r.data["memberPersonalKeys"]), member.Key.ID)
	for _, actor := range []string{"ba", "paa", "om"} {
		require.Positive(t, f.human(t, actor, fmt.Sprintf(`{memberPersonalKeys(userID:%q){id}}`, f.h.UUID("om"))).errors)
	}
	require.Positive(t, f.gql(t, admin.Token, fmt.Sprintf(`{memberPersonalKeys(userID:%q){id}}`, f.h.UUID("om"))).errors)
	require.Positive(t, f.gql(t, foreign.Token, fmt.Sprintf(`mutation{revokePersonalKey(id:%q,userID:%q)}`, member.Key.ID, f.h.UUID("om"))).errors)

	for _, op := range []string{
		`mutation{masked:createPersonalKey(name:"Nested") {key{id}}}`,
		`mutation{masked:endAllAuthSessionsByCurrentUser}`,
		fmt.Sprintf(`mutation {masked:createBasicAuth(input:{username:"synthetic",password:"synthetic credential input",userID:%q})}`, f.h.UUID("om")),
		fmt.Sprintf(`mutation {masked:addAuthSubject(input:{providerID:"basic",subjectID:"synthetic",userID:%q})}`, f.h.UUID("om")),
	} {
		got := f.gql(t, admin.Token, op)
		require.Equal(t, http.StatusOK, got.status, op)
		require.Positive(t, got.errors, op)
	}
	r = f.gql(t, admin.Token, fmt.Sprintf(`mutation{createService(input:{name:"Deployed by synthetic key",escalationPolicyID:%q}){id}}`, f.h.UUID("ep-a")))
	r.requireOK(t, "createService")
	require.Equal(t, "true", s2Scalar(t, f.s2Fixture, `SELECT EXISTS(SELECT FROM global_root_create_audit_events WHERE actor_id=$1
		AND represented_human_id=$2 AND actor_kind='machine' AND outcome='committed')::text`, admin.Key.ID, f.h.UUID("oa")))

	f.gql(t, admin.Token, fmt.Sprintf(`mutation{updateService(input:{id:%q,name:"Personal Key home update"})}`, f.h.UUID("svc-a"))).requireOK(t, "updateService")
	f.gql(t, admin.Token, fmt.Sprintf(`mutation{updateService(input:{id:%q,name:"Personal Key refused foreign update"})}`, f.h.UUID("svc-b"))).requireDenied(t)
	f.gql(t, platform.Token, fmt.Sprintf(`mutation{updateService(input:{id:%q,name:"Personal Key global update"})}`, f.h.UUID("svc-b"))).requireOK(t, "updateService")
	require.Equal(t, "2", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM service_update_audit_events WHERE actor_kind='machine'
		AND (actor_id=$1 AND represented_human_id=$2 OR actor_id=$3 AND represented_human_id=$4) AND outcome='committed'`,
		admin.Key.ID, f.h.UUID("oa"), platform.Key.ID, f.h.UUID("pd0")))
	read := f.gql(t, platform.Token, fmt.Sprintf(`{service(id:%q){id organization{id} escalationPolicy{id}}
		services(input:{targetOrganizationID:%q,first:1}){nodes{id}pageInfo{endCursor}}}`, f.h.UUID("svc-b"), f.h.UUID("s2-org-b")))
	read.requireOK(t, "service")
	require.Contains(t, string(read.data["service"]), f.h.UUID("ep-b"))
	require.Contains(t, string(read.data["services"]), f.h.UUID("svc-b"))
	require.NotContains(t, string(read.data["services"]), f.h.UUID("svc-a"))

	f.gql(t, member.Token, fmt.Sprintf(`mutation{createUserOverride(input:{scheduleID:%q,start:"2090-06-01T00:00:00Z",end:"2090-06-01T01:00:00Z",addUserID:%q}){id}}`,
		f.h.UUID("sched-a"), f.h.UUID("aowner"))).requireOK(t, "createUserOverride")
	f.gql(t, member.Token, fmt.Sprintf(`mutation{updateUserContactMethod(input:{id:%q,name:"Personal CM"})}`, f.h.UUID("cm-om"))).requireOK(t, "updateUserContactMethod")
	f.gql(t, member.Token, fmt.Sprintf(`mutation{updateUserContactMethod(input:{id:%q,name:"Denied CM"})}`, f.h.UUID("cm-b"))).requireDenied(t)
	personalAlert(t, f, member)
	personalCMNRDeletion(t, f, platform)

	neverUsed := f.issue(t, "om", nil)
	for _, role := range []string{"ORG_ADMIN", "ORG_MEMBER"} {
		s2Exec(t, f.s2Fixture, `UPDATE user_organization_assignments SET organization_role=$2,authoritative_evaluated_at=authoritative_evaluated_at+interval '1 microsecond' WHERE user_id=$1`, f.h.UUID("om"), role)
		require.Equal(t, http.StatusUnauthorized, f.gql(t, member.Token, q).status)
		require.Equal(t, http.StatusUnauthorized, f.gql(t, neverUsed.Token, q).status)
	}
	changed := f.issue(t, "om", nil)
	for _, role := range []string{"admin", "user"} {
		s2Exec(t, f.s2Fixture, `UPDATE users SET role=$2 WHERE id=$1`, f.h.UUID("om"), role)
		require.Equal(t, http.StatusUnauthorized, f.gql(t, changed.Token, q).status)
	}
	live := f.issue(t, "om", nil)
	s2Exec(t, f.s2Fixture, `UPDATE user_organization_assignments SET authoritative_evaluated_at=authoritative_evaluated_at+interval '1 microsecond',source_config_version='pk-test' WHERE user_id=$1`, f.h.UUID("om"))
	f.gql(t, live.Token, q).requireOK(t, "currentOrganizationContext")
	s2Exec(t, f.s2Fixture, `UPDATE user_organization_assignments SET effective_organization_id=$2,
		effective_normal_organization_id=NULL,effective_organization_classification='DEFAULT',
		organization_role='NONE',mapping_outcome='ZERO',matched_count=0,
		authoritative_evaluated_at=authoritative_evaluated_at+interval '1 microsecond' WHERE user_id=$1`, f.h.UUID("om"), organization.DefaultOrganizationID)
	require.Equal(t, http.StatusUnauthorized, f.gql(t, live.Token, q).status)
	for _, org := range []string{"a", "b", "a"} {
		s2Exec(t, f.s2Fixture, `UPDATE user_organization_assignments SET effective_organization_id=$2,
			effective_normal_organization_id=$2,effective_organization_classification='NORMAL',
			organization_role='ORG_MEMBER',mapping_outcome='EXACTLY_ONE',matched_count=1 WHERE user_id=$1`,
			f.h.UUID("om"), f.h.UUID("s2-org-"+org))
		require.Equal(t, http.StatusUnauthorized, f.gql(t, live.Token, q).status)
		if org == "b" {
			require.Equal(t, http.StatusUnauthorized, f.gql(t, neverUsed.Token, q).status)
		}
	}
	transient := f.issue(t, "om", nil)
	s2Exec(t, f.s2Fixture, "DELETE FROM user_organization_assignments WHERE user_id=$1", f.h.UUID("om"))
	require.Equal(t, http.StatusUnauthorized, f.gql(t, transient.Token, q).status)
	s2Exec(t, f.s2Fixture, `INSERT INTO user_organization_assignments
		(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,
		 organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
		VALUES ($1,$2,'NORMAL',$2,'ORG_MEMBER','EXACTLY_ONE',now(),'personal-reassignment',1)`, f.h.UUID("om"), f.h.UUID("s2-org-a"))
	require.Equal(t, http.StatusUnauthorized, f.gql(t, transient.Token, q).status)
	f.issue(t, "om", nil)

	memberKey := f.issue(t, "om", nil)
	revoked := f.gql(t, admin.Token, fmt.Sprintf(`mutation {revokePersonalKey(id:%q,userID:%q)}`, memberKey.Key.ID, f.h.UUID("om")))
	t.Run("revoke_audit", func(t *testing.T) {
		revoked.requireOK(t, "revokePersonalKey")
		require.Equal(t, http.StatusUnauthorized, f.gql(t, memberKey.Token, q).status)
		require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
		WHERE operation='personal_key.revoke' AND actor_kind='machine' AND actor_id=$1
		AND represented_human_id=$2 AND target_id=$3`, admin.Key.ID, f.h.UUID("oa"), memberKey.Key.ID))
	})
}

func personalUserDeletion(t *testing.T, f personalFixture) {
	t.Helper()
	const owner = "spare"
	userID := f.h.UUID(owner)
	key := f.issue(t, owner, nil)
	preview := func() string {
		r := f.human(t, "paa", fmt.Sprintf(`{deletionPreview(input:{operation:DELETE_RESOURCES,targets:[{type:USER,id:%q}]},first:100){complete canProceed impactVersion}}`, userID))
		r.requireOK(t, "deletionPreview")
		var plan graphql2.DeletionPreview
		require.NoError(t, json.Unmarshal(r.data["deletionPreview"], &plan))
		require.True(t, plan.Complete)
		require.True(t, plan.CanProceed)
		require.NotEmpty(t, plan.ImpactVersion)
		return nativeWithConfirmation(nativeDelete("user", userID), plan.ImpactVersion)
	}
	mutation := preview()
	db := f.h.App().DB()
	assign, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = assign.Rollback() }()
	var user string
	require.NoError(t, assign.QueryRowContext(t.Context(), `SELECT user_id::text FROM user_organization_assignments WHERE user_id=$1 FOR UPDATE`, userID).Scan(&user))
	require.Equal(t, userID, user)
	f.human(t, "paa", mutation).requireDenied(t)
	require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM personal_graphql_api_keys WHERE id=$1`, key.Key.ID))
	f.gql(t, key.Token, `{user{id}}`).requireOK(t, "user")
	_, err = assign.ExecContext(t.Context(), `UPDATE user_organization_assignments SET organization_role='ORG_ADMIN' WHERE user_id=$1`, userID)
	require.NoError(t, err)
	require.NoError(t, assign.Rollback())
	f.gql(t, key.Token, `{user{id}}`).requireOK(t, "user")
	f.human(t, "paa", preview()).requireOK(t, "deleteAll")
	require.Equal(t, http.StatusUnauthorized, f.gql(t, key.Token, `{user{id}}`).status)
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM personal_graphql_api_keys WHERE id=$1`, key.Key.ID))
	require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM user_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`, userID))
	require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events WHERE target_id=$1 AND operation='personal_key.create'`, key.Key.ID))
}

func TestPersonalGraphQLKeyCompetition(t *testing.T) {
	f := newPersonalFixture(t)
	userID := f.h.UUID("om")
	db := f.h.App().DB()
	before := f.issue(t, "om", nil)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(t.Context(), `UPDATE user_organization_assignments SET organization_role='ORG_ADMIN',authoritative_evaluated_at=authoritative_evaluated_at+interval '1 microsecond' WHERE user_id=$1`, userID)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	body := `{"query":"mutation {createPersonalKey(name:\"Concurrent issuance\"){key{id}}}"}`
	request, err := lifecycleRequest(ctx, f.h.URL(), http.MethodPost, "/api/graphql", f.tokens["om"], body, false)
	require.NoError(t, err)
	endpoint := f.h.URL()
	done := make(chan lifecycleReply, 1)
	go func() {
		r, e := (&http.Client{Timeout: 8 * time.Second}).Do(request)
		if e != nil {
			done <- lifecycleReply{err: e}
			return
		}
		done <- lifecycleResponse(r)
	}()
	require.Eventually(t, func() bool {
		var found bool
		e := db.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT FROM pg_stat_activity
			WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%FOR NO KEY UPDATE%' AND pid<>pg_backend_pid())`).Scan(&found)
		return e == nil && found
	}, 4*time.Second, 20*time.Millisecond)
	require.NoError(t, tx.Commit())
	reply := (<-done).requireCode(t, http.StatusOK)
	var payload struct {
		Errors []json.RawMessage
		Data   struct {
			CreatePersonalKey struct{ Key struct{ ID string } }
		}
	}
	require.NoError(t, json.Unmarshal(reply.body, &payload))
	require.Empty(t, payload.Errors)
	require.NotEmpty(t, payload.Data.CreatePersonalKey.Key.ID)
	require.Equal(t, "true", s2Scalar(t, f.s2Fixture, `SELECT (k.organization_role='ORG_ADMIN' AND k.authority_version=u.personal_key_authority_version)::text
		FROM personal_graphql_api_keys k JOIN users u ON k.user_id=u.id WHERE k.id=$1`, payload.Data.CreatePersonalKey.Key.ID))
	require.Equal(t, http.StatusUnauthorized, f.gql(t, before.Token, `{user{id}}`).status)

	after := f.issue(t, "om", nil)
	version := s2Scalar(t, f.s2Fixture, `SELECT personal_key_authority_version::text FROM users WHERE id=$1`, userID)
	rolledBack, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = rolledBack.Rollback() }()
	_, err = rolledBack.ExecContext(t.Context(), "UPDATE user_organization_assignments SET organization_role='ORG_MEMBER' WHERE user_id=$1", userID)
	require.NoError(t, err)
	f.gql(t, after.Token, `{user{id}}`).requireOK(t, "user")
	require.NoError(t, rolledBack.Rollback())
	require.Equal(t, version, s2Scalar(t, f.s2Fixture, `SELECT personal_key_authority_version::text FROM users WHERE id=$1`, userID))
	f.gql(t, after.Token, `{user{id}}`).requireOK(t, "user")

	revoke := fmt.Sprintf(`{"query":"mutation { revokePersonalKey(id:\"%s\") }"}`, after.Key.ID)
	done = make(chan lifecycleReply, 2)
	for range 2 {
		go func() {
			done <- lifecycleHTTP(t.Context(), endpoint, http.MethodPost, "/api/graphql", f.tokens["om"], revoke, false)
		}()
	}
	if !t.Run("concurrent_revoke", func(t *testing.T) {
		for range 2 {
			reply := (<-done).requireCode(t, http.StatusOK)
			var checked struct {
				Data   struct{ RevokePersonalKey bool }
				Errors []json.RawMessage
			}
			require.NoError(t, json.Unmarshal(reply.body, &checked))
			require.Empty(t, checked.Errors)
			require.True(t, checked.Data.RevokePersonalKey)
		}
		require.Equal(t, http.StatusUnauthorized, f.gql(t, after.Token, `{user{id}}`).status)
		require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
		WHERE operation='personal_key.revoke' AND target_id=$1 AND outcome='committed'`, after.Key.ID))
	}) {
		return
	}
	personalUserDeletion(t, f)
}

func TestGAlertGlobalAuthorityAndFeedback(t *testing.T) {
	f := newPersonalFixture(t)
	member := f.issue(t, "om", nil)
	defaultPA := f.issue(t, "pd0", nil)
	const statusQuery = "SELECT status::text FROM alerts WHERE id=$1"
	create := func(token, service, summary string) int {
		t.Helper()
		res := f.gql(t, token, fmt.Sprintf(`mutation{createAlert(input:{serviceID:%q,summary:%q}){alertID}}`, service, summary))
		res.requireOK(t, "createAlert")
		var row struct{ AlertID int }
		require.NoError(t, json.Unmarshal(res.data["createAlert"], &row))
		return row.AlertID
	}
	a := create(member.Token, f.h.UUID("svc-a"), "Home alert")
	b := create(defaultPA.Token, f.h.UUID("svc-b"), "Foreign alert")
	f.gql(t, member.Token, fmt.Sprintf(`mutation{createAlert(input:{serviceID:%q,summary:"Foreign denied"}){id}}`, f.h.UUID("svc-b"))).requireDenied(t)
	f.gql(t, member.Token, `{alerts(input:{allNormalOrganizations:true}){nodes{alertID}}}`).requireDenied(t)
	for _, actor := range []string{"paa", "pd0"} {
		result := f.human(t, actor, `{alerts(input:{allNormalOrganizations:true}){nodes{alertID}}}`)
		result.requireOK(t, "alerts")
		require.Contains(t, string(result.data["alerts"]), fmt.Sprintf(`"alertID":%d`, a))
		require.Contains(t, string(result.data["alerts"]), fmt.Sprintf(`"alertID":%d`, b))
	}
	f.gql(t, defaultPA.Token, fmt.Sprintf(`{alert(id:%d){alertID service{id}}}`, b)).requireOK(t, "alert")

	f.gql(t, member.Token, fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d],noiseReason:"synthetic"}){noiseReason}}`, a)).requireOK(t, "updateAlerts")
	require.Equal(t, "synthetic", s2Scalar(t, f.s2Fixture, "SELECT noise_reason FROM alert_feedback WHERE alert_id=$1", a))
	f.gql(t, member.Token, fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d],noiseReason:"",newStatus:StatusClosed}){alertID}}`, a)).requireDenied(t)
	f.gql(t, member.Token, fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d]}){alertID}}`, a)).requireDenied(t)
	require.Equal(t, "triggered", s2Scalar(t, f.s2Fixture, statusQuery, a))
	require.Equal(t, "synthetic", s2Scalar(t, f.s2Fixture, "SELECT noise_reason FROM alert_feedback WHERE alert_id=$1", a))

	s2Exec(t, f.s2Fixture, `CREATE FUNCTION fail_feedback_audit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF NEW.operation='alert.feedback_update' AND NEW.outcome='committed' THEN
	    RAISE EXCEPTION 'synthetic feedback rollback'; END IF; RETURN NEW; END; $$;
	CREATE TRIGGER fail_feedback_audit BEFORE INSERT ON product_audit_events
	FOR EACH ROW EXECUTE FUNCTION fail_feedback_audit()`)
	done := f.h.ExpectBackendError("product audit persistence unavailable")
	f.gql(t, member.Token, fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d],noiseReason:""}){alertID}}`, a)).requireDenied(t)
	done()
	require.Equal(t, "synthetic", s2Scalar(t, f.s2Fixture, "SELECT noise_reason FROM alert_feedback WHERE alert_id=$1", a))
	s2Exec(t, f.s2Fixture, `DROP TRIGGER fail_feedback_audit ON product_audit_events`)
	f.gql(t, member.Token, fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d],noiseReason:""}){noiseReason}}`, a)).requireOK(t, "updateAlerts")
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, "SELECT count(*)::text FROM alert_feedback WHERE alert_id=$1", a))
	require.Equal(t, "triggered", s2Scalar(t, f.s2Fixture, statusQuery, a))
	require.Equal(t, "2", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
	WHERE operation='alert.feedback_update' AND outcome='committed' AND target_sequence_id=$1
	  AND actor_kind='machine' AND actor_id=$2 AND represented_human_id=$3 AND parent_id=$4`,
		a, member.Key.ID, f.h.UUID("om"), f.h.UUID("svc-a")))

	serviceAck := fmt.Sprintf(`mutation{updateAlertsByService(input:{serviceID:%q,newStatus:StatusAcknowledged})}`, f.h.UUID("svc-a"))
	f.gql(t, member.Token, serviceAck).requireDenied(t)
	f.human(t, "oa", serviceAck).requireOK(t, "updateAlertsByService")
	require.Equal(t, "active", s2Scalar(t, f.s2Fixture, statusQuery, a))
	batch := fmt.Sprintf(`mutation{updateAlerts(input:{alertIDs:[%d,%d],newStatus:StatusClosed}){status}}`, a, b)
	f.gql(t, defaultPA.Token, batch).requireOK(t, "updateAlerts")
	require.Equal(t, "closed", s2Scalar(t, f.s2Fixture, statusQuery, a))
	require.Equal(t, "closed", s2Scalar(t, f.s2Fixture, statusQuery, b))
	exact := f.human(t, "pd0", `mutation{setConfig(input:[{id:"Maintenance.AlertCleanupDays",value:"9007199254740993"}])}`)
	exact.requireOK(t, "setConfig")
	f.human(t, "paa", `mutation{setConfig(input:[{id:"General.ApplicationName",value:"Synthetic Alert Fixture"}])}`).requireOK(t, "setConfig")
	precise := f.human(t, "pd0", `{config(all:true){id value}}`)
	precise.requireOK(t, "config")
	require.JSONEq(t, `[{"id":"Maintenance.AlertCleanupDays","value":"9007199254740993"}]`, string(precise.data["config"]))
	retention := f.human(t, "pd0", `mutation{setConfig(input:[{id:"Maintenance.AlertCleanupDays",value:"9223372036854775807"}])}`)
	retention.requireOK(t, "setConfig")
	values := f.human(t, "pd0", `{config(all:true){id value}}`)
	values.requireOK(t, "config")
	require.JSONEq(t, `[{"id":"Maintenance.AlertCleanupDays","value":"9223372036854775807"}]`, string(values.data["config"]))
	f.human(t, "pd0", `mutation{setConfig(input:[{id:"Maintenance.AlertCleanupDays",value:"9223372036854775808"}])}`).requireDenied(t)
	f.human(t, "oa", `mutation{setConfig(input:[{id:"Maintenance.AlertCleanupDays",value:"1"}])}`).requireDenied(t)

	f.gql(t, defaultPA.Token, `query{alertNotificationEvidence(messageID:"00000000-0000-0000-0000-000000000002"){originalMemberCount}}`).requireDenied(t)
}
