package smoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/auth/authtoken"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/service/updateaudit"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/log"
)

func serviceAuditHarness(t *testing.T) *harness.Harness {
	t.Helper()
	h := harness.NewHarness(t, servicePlatformAdminSQL, "")
	t.Cleanup(h.Close)
	pauseStepOrganizationEngine(t, h)
	return h
}

func serviceAuditRows(t *testing.T, h *harness.Harness) string {
	t.Helper()
	var rows string
	require.NoError(t, h.App().DB().QueryRow(`SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY occurred_at,event_id),'[]')::text FROM service_update_audit_events e`).Scan(&rows))
	var parsed any
	require.NoError(t, json.Unmarshal([]byte(rows), &parsed))
	if dir := os.Getenv("SERVICE_UPDATE_AUDIT_EVIDENCE"); dir != "" {
		data, err := json.MarshalIndent(parsed, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "-")+".json"), append(data, '\n'), 0600))
	}
	return rows
}

// This same test must first fail on exact S1 after proving the business update
// succeeded. Authentication is the canonical production signed-session HTTP path.
func TestServiceUpdateAuditSignedHTTP(t *testing.T) {
	h := serviceAuditHarness(t)
	ikSetAuthority(t, h, "ORG_MEMBER", true)
	q := fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"synthetic-audit-description"})}`, h.UUID("service-b"))
	r := stepOrganizationQuery(t, h, q)
	require.Empty(t, r.Errors)
	var description string
	require.NoError(t, h.App().DB().QueryRow(`SELECT description FROM services WHERE id=$1`, h.UUID("service-b")).Scan(&description))
	require.Equal(t, "synthetic-audit-description", description)
	t.Log("signed-session foreign update and independently read business row confirmed")
	var relation sql.NullString
	require.NoError(t, h.App().DB().QueryRow(`SELECT to_regclass('public.service_update_audit_events')::text`).Scan(&relation))
	require.True(t, relation.Valid, "RED oracle: successful S1 update has no persistent product audit storage")
	var actor, home, target, service, role, outcome, operation, source string
	var mask int
	require.NoError(t, h.App().DB().QueryRow(`SELECT actor_id,home_organization_id,target_organization_id,service_id,authority_role,outcome,operation,authority_source,requested_fields FROM service_update_audit_events`).Scan(&actor, &home, &target, &service, &role, &outcome, &operation, &source, &mask))
	require.Equal(t, h.UUID("user-a"), actor)
	require.NotEqual(t, home, target)
	require.Equal(t, harness.SmokeOrganizationID, home)
	require.Equal(t, h.UUID("org-b"), target)
	require.Equal(t, h.UUID("service-b"), service)
	require.Equal(t, "platform_admin", role)
	require.Equal(t, "committed", outcome)
	require.Equal(t, "service.update", operation)
	require.Equal(t, "current_local_user_organization_at_admission", source)
	require.Equal(t, 2, mask)
	var alerts int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM alerts WHERE service_id=$1`, service).Scan(&alerts))
	require.Zero(t, alerts, "audit must not depend on Alert existence")
	require.NotContains(t, serviceAuditRows(t, h), description)
}

func serviceAuditCount(t *testing.T, h *harness.Harness) int {
	t.Helper()
	var n int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM service_update_audit_events`).Scan(&n))
	return n
}

func TestServiceUpdateAuditRolesAndAttempts(t *testing.T) {
	h := serviceAuditHarness(t)
	for _, tc := range []struct {
		role                 string
		pa, foreign, allowed bool
		outcome              string
	}{
		{"ORG_MEMBER", true, false, true, "committed"},
		{"ORG_MEMBER", true, true, true, "committed"},
		{"ORG_ADMIN", true, false, true, "committed"},
		{"ORG_ADMIN", true, true, true, "committed"},
		{"ORG_ADMIN", false, false, true, "committed"},
		{"ORG_ADMIN", false, true, false, "validation_failed"},
		{"ORG_MEMBER", false, false, false, "denied"},
		{"ORG_MEMBER", false, true, false, "denied"},
	} {
		ikSetAuthority(t, h, tc.role, tc.pa)
		id := h.UUID("service-a")
		if tc.foreign {
			id = h.UUID("service-b")
		}
		before := serviceAuditCount(t, h)
		var wait func()
		if !tc.allowed && tc.role == "ORG_ADMIN" {
			wait = h.ExpectBackendError("sql: no rows in result set")
		}
		r := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"safe synthetic update"})}`, id))
		if wait != nil {
			wait()
		}
		if tc.allowed {
			require.Empty(t, r.Errors)
		} else {
			require.NotEmpty(t, r.Errors)
		}
		require.Equal(t, before+1, serviceAuditCount(t, h))
		var outcome, actor, home, orgRole string
		var target sql.NullString
		require.NoError(t, h.App().DB().QueryRow(`SELECT outcome,actor_id,home_organization_id,organization_role,target_organization_id FROM service_update_audit_events ORDER BY occurred_at DESC LIMIT 1`).Scan(&outcome, &actor, &home, &orgRole, &target))
		require.Equal(t, tc.outcome, outcome)
		require.Equal(t, h.UUID("user-a"), actor)
		require.Equal(t, harness.SmokeOrganizationID, home)
		require.Equal(t, tc.role, orgRole)
		if tc.allowed {
			require.True(t, target.Valid)
			if tc.foreign {
				require.Equal(t, h.UUID("org-b"), target.String)
			} else {
				require.Equal(t, home, target.String)
			}
		} else {
			require.False(t, target.Valid, "denied lookup must not fabricate target from Home/input")
		}
	}
	ikSetAuthority(t, h, "ORG_ADMIN", true)
	before := serviceAuditCount(t, h)
	r := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{first:updateService(input:{id:%q,description:"first committed"}) second:updateService(input:{id:%q,name:""})}`, h.UUID("service-b"), h.UUID("service-b")))
	require.NotEmpty(t, r.Errors)
	// The later non-null field error can null the GraphQL response. The earlier
	// mutation's independent database commit must nevertheless remain durable.
	require.Equal(t, before+2, serviceAuditCount(t, h))
	var attempts, requests int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(DISTINCT attempt_id),count(DISTINCT request_id) FROM (SELECT * FROM service_update_audit_events ORDER BY occurred_at DESC LIMIT 2) e`).Scan(&attempts, &requests))
	require.Equal(t, 2, attempts)
	require.Equal(t, 1, requests)
	// Repeating an HTTP invocation is a fresh attempt, not mutation idempotency.
	r = stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"first committed"})}`, h.UUID("service-b")))
	require.Empty(t, r.Errors)
	var description string
	require.NoError(t, h.App().DB().QueryRow(`SELECT description FROM services WHERE id=$1`, h.UUID("service-b")).Scan(&description))
	require.Equal(t, "first committed", description)
	duplicate := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,name:"Service A"})}`, h.UUID("service-b")))
	require.NotEmpty(t, duplicate.Errors)
	require.Contains(t, fmt.Sprint(duplicate.Errors), "already in use", "existing duplicate-name field behavior is retained")
	noop := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q})}`, h.UUID("service-b")))
	require.Empty(t, noop.Errors)
	var mask int
	require.NoError(t, h.App().DB().QueryRow(`SELECT requested_fields FROM service_update_audit_events ORDER BY occurred_at DESC LIMIT 1`).Scan(&mask))
	require.Zero(t, mask)
	expires := h.Now().Add(45 * time.Minute)
	combined := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,name:"Combined Fields",description:"combined update",maintenanceExpiresAt:%q,escalationPolicyID:%q})}`, h.UUID("service-b"), expires.Format(time.RFC3339), h.UUID("replacement")))
	require.Empty(t, combined.Errors)
	require.NoError(t, h.App().DB().QueryRow(`SELECT requested_fields FROM service_update_audit_events ORDER BY occurred_at DESC LIMIT 1`).Scan(&mask))
	require.Equal(t, 15, mask)
	serviceAuditRows(t, h)
}

func TestServiceUpdateAuditAdmissionChanges(t *testing.T) {
	h := serviceAuditHarness(t)
	ikSetAuthority(t, h, "ORG_MEMBER", true)
	token := h.GraphQLToken(h.UUID("user-a"))
	query := func(id string) *stepOrganizationResponse {
		return stepOrganizationPost(t, h, map[string]any{"query": fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"request-current audit"})}`, id)}, token, false)
	}
	require.Empty(t, query(h.UUID("service-b")).Errors)
	_, err := h.App().DB().Exec(`UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`, h.UUID("user-a"), h.UUID("org-c"))
	require.NoError(t, err)
	require.Empty(t, query(h.UUID("service-b")).Errors)
	var home, target string
	require.NoError(t, h.App().DB().QueryRow(`SELECT home_organization_id,target_organization_id FROM service_update_audit_events ORDER BY occurred_at DESC LIMIT 1`).Scan(&home, &target))
	require.Equal(t, h.UUID("org-c"), home)
	require.Equal(t, h.UUID("org-b"), target)
	ikSetAuthority(t, h, "ORG_ADMIN", false)
	require.Empty(t, query(h.UUID("service-c")).Errors)
	ikSetAuthority(t, h, "ORG_MEMBER", false)
	require.NotEmpty(t, query(h.UUID("service-c")).Errors)
	_, err = h.App().DB().Exec(`UPDATE user_organization_assignments SET effective_organization_id=(SELECT id FROM organizations WHERE classification='DEFAULT'),effective_organization_classification='DEFAULT',effective_normal_organization_id=NULL,organization_role='NONE',mapping_outcome='ZERO',matched_count=0 WHERE user_id=$1`, h.UUID("user-a"))
	require.NoError(t, err)
	before := serviceManagementSnapshot(t, h)
	auditCount := serviceAuditCount(t, h)
	require.NotEmpty(t, query(h.UUID("service-c")).Errors)
	require.Equal(t, before, serviceManagementSnapshot(t, h))
	require.Equal(t, auditCount+1, serviceAuditCount(t, h))
	_, err = h.App().DB().Exec(`DELETE FROM user_organization_assignments WHERE user_id=$1`, h.UUID("user-a"))
	require.NoError(t, err)
	before = serviceManagementSnapshot(t, h)
	require.NotEmpty(t, query(h.UUID("service-c")).Errors)
	require.Equal(t, before, serviceManagementSnapshot(t, h))
	require.Equal(t, auditCount+2, serviceAuditCount(t, h))
	var unknown, oldHome int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FILTER(WHERE actor_kind='unknown' AND home_organization_id IS NULL),count(*) FILTER(WHERE home_organization_id=$1) FROM service_update_audit_events`, harness.SmokeOrganizationID).Scan(&unknown, &oldHome))
	events := serviceAdmissionAuditEvents(t, serviceAuditRows(t, h))
	require.Equal(t, 2, unknown)
	require.Equal(t, 1, oldHome, "historical Home attribution must not follow later assignment changes")
	require.Len(t, events, auditCount+2)
	for _, event := range events[auditCount:] {
		requireServiceAdmissionDenial(t, event, updateaudit.Description)
	}
}

func TestServiceUpdateAuditHistoricalRelationship(t *testing.T) {
	h := serviceAuditHarness(t)
	ikSetAuthority(t, h, "ORG_MEMBER", true)
	_, err := h.App().DB().Exec(`UPDATE services SET escalation_policy_id=$2 WHERE id=$1`, h.UUID("service-b"), h.UUID("policy-a"))
	require.NoError(t, err)
	before := serviceManagementSnapshot(t, h)
	wait := h.ExpectBackendError("sql: no rows in result set")
	r := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"must not repair legacy relation"})}`, h.UUID("service-b")))
	wait()
	require.NotEmpty(t, r.Errors)
	require.Equal(t, before, serviceManagementSnapshot(t, h))
	var outcome, reason string
	var target, service sql.NullString
	require.NoError(t, h.App().DB().QueryRow(`SELECT outcome,reason_code,target_organization_id,service_id FROM service_update_audit_events`).Scan(&outcome, &reason, &target, &service))
	require.Equal(t, "validation_failed", outcome)
	require.Equal(t, "target_unavailable", reason)
	require.False(t, target.Valid)
	require.False(t, service.Valid)
	serviceAuditRows(t, h)
}

func serviceAdmissionAuditEvents(t *testing.T, rows string) []map[string]any {
	t.Helper()
	var events []map[string]any
	require.NoError(t, json.Unmarshal([]byte(rows), &events))
	return events
}

func requireServiceAdmissionDenial(t *testing.T, event map[string]any, mask updateaudit.RequestedFields) {
	t.Helper()
	for _, key := range []string{"actor_kind", "authority_source", "authority_role", "organization_role"} {
		require.Equal(t, "unknown", event[key], key)
	}
	for _, key := range []string{"actor_id", "home_organization_id", "service_id", "target_organization_id"} {
		require.Contains(t, event, key)
		require.Nil(t, event[key], key)
	}
	require.Equal(t, "service.update", event["operation"])
	require.Equal(t, "denied", event["outcome"])
	require.Equal(t, "authority_denied", event["reason_code"])
	require.Equal(t, float64(mask), event["requested_fields"])
	for _, key := range []string{"event_id", "attempt_id", "request_id"} {
		id, err := uuid.Parse(fmt.Sprint(event[key]))
		require.NoError(t, err, key)
		require.NotEqual(t, uuid.Nil, id, key)
	}
	when, err := time.Parse(time.RFC3339Nano, fmt.Sprint(event["occurred_at"]))
	require.NoError(t, err)
	require.False(t, when.IsZero())
}

func TestServiceUpdateAuditPreResolverScope(t *testing.T) {
	h := serviceAuditHarness(t)
	t.Cleanup(func() { serviceAuditRows(t, h) })
	p := newServiceAdmissionProbe(t, h)
	serviceID := h.UUID("service-a")

	t.Run("non_human", func(t *testing.T) {
		document := serviceAdmissionUpdate(serviceID, "SYNTHETIC_PRE_RESOLVER_DESCRIPTION")
		machine := legacyRetirementToken(t, h, document)
		before := serviceManagementSnapshot(t, h)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.URL()+"/api/graphql",
			strings.NewReader(fmt.Sprintf(`{"query":%q}`, document)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		require.Zero(t, serviceAuditCount(t, h))

		legacyRetirementDenied(t, h, machine, map[string]any{"query": document})
		require.Zero(t, serviceAuditCount(t, h))
		require.Equal(t, before, serviceManagementSnapshot(t, h))
	})

	member := serviceAdmissionState{home: harness.SmokeOrganizationID, role: "ORG_MEMBER"}
	t.Run("resolver_denial", func(t *testing.T) {
		p.update(t, member, serviceID, member.home, "member rejection", false)
		require.Equal(t, 1, serviceAuditCount(t, h))
	})

	t.Run("default_authority", func(t *testing.T) {
		def := serviceAdmissionState{home: organization.DefaultOrganizationID, role: "NONE"}
		p.commitAuthority(t, member, def)
		p.authority(t, def)

		t.Run("other_mutation_alias", func(t *testing.T) {
			before, auditCount := serviceManagementSnapshot(t, h), serviceAuditCount(t, h)
			// A client alias cannot make another mutation a Service Update.
			other := p.request(t, fmt.Sprintf(`mutation{updateService:createService(input:{name:"SYNTHETIC_OTHER_MUTATION",escalationPolicyID:%q}){id}}`, h.UUID("policy-a")))
			require.Len(t, other.Errors, 1)
			require.Contains(t, other.Errors[0].Message, "access denied")
			require.Equal(t, before, serviceManagementSnapshot(t, h))
			require.Equal(t, auditCount, serviceAuditCount(t, h))
		})

		t.Run("update_aliases", func(t *testing.T) {
			before, auditCount := serviceManagementSnapshot(t, h), serviceAuditCount(t, h)
			// Independent fields execute before gqlgen nulls the top-level response.
			r := p.request(t, fmt.Sprintf(`mutation{
		first:updateService(input:{id:%q,name:"SYNTHETIC_A1_NAME",description:"SYNTHETIC_A1_DESCRIPTION",maintenanceExpiresAt:%q,escalationPolicyID:%q})
		second:updateService(input:{id:%q})
	}`, serviceID, h.Now().Add(time.Hour).Format(time.RFC3339), h.UUID("policy-a"), h.UUID("service-b")))
			require.Len(t, r.Errors, 2)
			require.Equal(t, harness.QLPath("first"), r.Errors[0].Path)
			require.Equal(t, harness.QLPath("second"), r.Errors[1].Path)
			for _, gqlErr := range r.Errors {
				require.Contains(t, gqlErr.Message, "access denied")
			}
			require.JSONEq(t, `null`, string(r.Data))
			require.Equal(t, before, serviceManagementSnapshot(t, h))
			raw := serviceAuditRows(t, h)
			events := serviceAdmissionAuditEvents(t, raw)
			require.Len(t, events, auditCount+2)
			first, second := events[auditCount], events[auditCount+1]
			requireServiceAdmissionDenial(t, first, updateaudit.Name|updateaudit.Description|updateaudit.MaintenanceExpiresAt|updateaudit.EscalationPolicyID)
			requireServiceAdmissionDenial(t, second, 0)
			require.Equal(t, first["request_id"], second["request_id"])
			require.NotEqual(t, first["event_id"], second["event_id"])
			require.NotEqual(t, first["attempt_id"], second["attempt_id"])
			require.NotContains(t, raw, "SYNTHETIC_A1_")
			require.NotContains(t, raw, h.UUID("policy-a"))
		})

		t.Run("platform_admin", func(t *testing.T) {
			auditCount := serviceAuditCount(t, h)
			defaultPA := def
			defaultPA.platformAdmin = true
			p.commitAuthority(t, def, defaultPA)
			p.authority(t, defaultPA)
			p.update(t, defaultPA, serviceID, member.home, "approved Default PlatformAdmin update", true)
			require.Equal(t, auditCount+1, serviceAuditCount(t, h))
		})
	})
}

func TestServiceUpdateAuditAdmissionPersistenceFailure(t *testing.T) {
	h := serviceAuditHarness(t)
	p := newServiceAdmissionProbe(t, h)
	p.commitAuthority(t, serviceAdmissionState{home: harness.SmokeOrganizationID, role: "ORG_MEMBER"},
		serviceAdmissionState{home: organization.DefaultOrganizationID, role: "NONE"})
	backend := h.App()
	var database string
	require.NoError(t, backend.DB().QueryRowContext(t.Context(), `SELECT current_database()`).Scan(&database))
	cfg, err := pgx.ParseConfig(harness.DBURL(database))
	require.True(t, err == nil, "parse isolated database configuration")
	cfg.RuntimeParams["lock_timeout"] = "250ms"
	lookupDB := stdlib.OpenDB(*cfg)
	defer func() { require.NoError(t, lookupDB.Close()) }()
	constructor, err := executioncontext.NewHumanExecutionContextConstructor(organization.NewStore(lookupDB))
	require.NoError(t, err)
	a := graphqlapp.App{DB: backend.DB()}
	handler := backend.AuthHandler.WrapHandler(constructor.WrapHandler(a.Handler()))
	type diagnostic struct{ requestID, logs string }
	captured := make(chan diagnostic, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var out bytes.Buffer
		logger := log.NewLogger()
		logger.SetOutput(&out)
		ctx := log.SetRequestID(log.WithLogger(backend.Context(r.Context()), logger))
		ctx = log.WithField(ctx, "SyntheticContextField", "SYNTHETIC_A1_LOG_SECRET")
		handler.ServeHTTP(w, r.WithContext(ctx))
		captured <- diagnostic{log.RequestID(ctx), out.String()}
	}))
	defer server.Close()

	const clientRequestID = "44444444-4444-4444-8444-444444444444"
	request := func(t *testing.T) (stepOrganizationResponse, diagnostic) {
		t.Helper()
		query := serviceAdmissionUpdate(h.UUID("service-a"), "SYNTHETIC_A1_REQUEST_VALUE")
		body, err := json.Marshal(map[string]string{"query": query})
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/graphql", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Request-ID", clientRequestID)
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: p.token})
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var response stepOrganizationResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&response))
		select {
		case entry := <-captured:
			return response, entry
		case <-ctx.Done():
			t.Fatal("request diagnostic did not finish before the deadline")
			return response, diagnostic{}
		}
	}

	before := serviceManagementSnapshot(t, h)
	control, entry := request(t)
	require.Len(t, control.Errors, 1)
	require.Contains(t, control.Errors[0].Message, "access denied")
	events := serviceAdmissionAuditEvents(t, serviceAuditRows(t, h))
	require.Len(t, events, 1)
	requireServiceAdmissionDenial(t, events[0], updateaudit.Description)
	t.Run("request_id", func(t *testing.T) {
		require.Equal(t, entry.requestID, events[0]["request_id"])
		require.NotEqual(t, clientRequestID, entry.requestID)
		require.Empty(t, entry.logs)
	})

	t.Run("authority_lookup_error", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		blocker, err := backend.DB().BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() {
			if err := blocker.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
				t.Error("authority lookup blocker rollback failed")
			}
		}()
		_, err = blocker.ExecContext(ctx, `LOCK TABLE user_organization_assignments IN ACCESS EXCLUSIVE MODE`)
		require.NoError(t, err)
		_, err = organization.NewStore(lookupDB).FindCurrentHumanOrganization(ctx, uuid.MustParse(p.user))
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "55P03", pgErr.Code)
		unavailable, diagnostic := request(t)
		require.Len(t, unavailable.Errors, 1)
		require.Equal(t, "access denied: current Human authority is required", unavailable.Errors[0].Message)
		require.Empty(t, diagnostic.logs)
		require.Equal(t, 1, serviceAuditCount(t, h))
		require.NoError(t, blocker.Rollback())
		require.Equal(t, before, serviceManagementSnapshot(t, h))
	})

	t.Run("persistence_failure", func(t *testing.T) {
		_, err := backend.DB().Exec(`CREATE FUNCTION a1_audit_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'SYNTHETIC_A1_SQL_ERROR'; END $$;
		CREATE TRIGGER a1_audit_test_fail BEFORE INSERT ON service_update_audit_events
		FOR EACH ROW EXECUTE FUNCTION a1_audit_test_fail()`)
		require.NoError(t, err)

		failed, fault := request(t)
		require.Equal(t, control, failed)
		require.Equal(t, before, serviceManagementSnapshot(t, h))
		require.Equal(t, 1, serviceAuditCount(t, h))
		require.Contains(t, fault.logs, "service.update audit persistence unavailable")
		require.Contains(t, fault.logs, "AuditFault=persistence_unavailable")
		require.Contains(t, fault.logs, "AuditRequestID="+fault.requestID)
		require.Contains(t, fault.logs, "AuditEventID=")
		require.Contains(t, fault.logs, "AuditAttemptID=")
		for _, sentinel := range []string{"SYNTHETIC_A1_", clientRequestID, h.UUID("service-a"), p.token, p.session.String()} {
			require.False(t, strings.Contains(fault.logs, sentinel), "audit fault log carried unapproved data")
		}
	})
}

func TestServiceUpdateAuditFailureAtomicity(t *testing.T) {
	h := serviceAuditHarness(t)
	ikSetAuthority(t, h, "ORG_MEMBER", true)
	_, err := h.App().DB().Exec(`CREATE FUNCTION audit_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.outcome='committed' THEN RAISE EXCEPTION 'SYNTHETIC_SQL_SECRET_RAW_DESTINATION'; END IF; RETURN NEW; END $$;
CREATE TRIGGER audit_test_fail BEFORE INSERT ON service_update_audit_events FOR EACH ROW EXECUTE FUNCTION audit_test_fail()`)
	require.NoError(t, err)
	before := serviceManagementSnapshot(t, h)
	wait := h.ExpectBackendError("service.update transaction failed")
	r := stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"must rollback"})}`, h.UUID("service-b")))
	wait()
	require.NotEmpty(t, r.Errors)
	require.Equal(t, before, serviceManagementSnapshot(t, h))
	var outcome, reason string
	require.NoError(t, h.App().DB().QueryRow(`SELECT outcome,reason_code FROM service_update_audit_events`).Scan(&outcome, &reason))
	require.Equal(t, "tx_failed", outcome)
	require.Equal(t, "audit_write_failed", reason)
	require.NotContains(t, serviceAuditRows(t, h), "SYNTHETIC_SQL_SECRET_RAW_DESTINATION")
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(b), "SYNTHETIC_SQL_SECRET_RAW_DESTINATION")
	_, err = h.App().DB().Exec(`DROP TRIGGER audit_test_fail ON service_update_audit_events`)
	require.NoError(t, err)
	r = stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"recovered"})}`, h.UUID("service-b")))
	require.Empty(t, r.Errors)
	require.Equal(t, 2, serviceAuditCount(t, h))
}

func TestServiceUpdateAuditVisibilityAndLocks(t *testing.T) {
	h := serviceAuditHarness(t)
	ikSetAuthority(t, h, "ORG_MEMBER", true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := h.App().DB().BeginTx(ctx, nil)
	require.NoError(t, err)
	var blocker int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker))
	_, err = tx.ExecContext(ctx, `LOCK TABLE service_update_audit_events IN SHARE MODE`)
	require.NoError(t, err)
	done := make(chan *stepOrganizationResponse, 1)
	defer func() {
		_ = tx.Rollback()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("update did not finish after blocker release")
		}
	}()
	go func() {
		done <- stepOrganizationQuery(t, h, fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"atomic visible",escalationPolicyID:%q})}`, h.UUID("service-b"), h.UUID("replacement")))
	}()
	require.Eventually(t, func() bool {
		var n int
		err := h.App().DB().QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&n)
		return err == nil && n == 1
	}, 10*time.Second, 10*time.Millisecond)
	var old string
	require.NoError(t, h.App().DB().QueryRowContext(ctx, `SELECT description FROM services WHERE id=$1`, h.UUID("service-b")).Scan(&old))
	require.Empty(t, old)
	require.Zero(t, serviceAuditCount(t, h), "independent connection must not see staged success")
	for _, probe := range []struct{ sql, id string }{
		{`SELECT id FROM services WHERE id=$1 FOR UPDATE`, h.UUID("service-b")},
		{`SELECT id FROM escalation_policies WHERE id=$1 FOR UPDATE`, h.UUID("policy-b")},
		{`SELECT id FROM escalation_policies WHERE id=$1 FOR UPDATE`, h.UUID("replacement")},
		{`SELECT id FROM organizations WHERE id=$1 FOR UPDATE`, h.UUID("org-b")},
		{`SELECT organization_id FROM normal_organizations WHERE organization_id=$1 FOR UPDATE`, h.UUID("org-b")},
	} {
		p, err := h.App().DB().BeginTx(ctx, nil)
		require.NoError(t, err)
		_, err = p.ExecContext(ctx, `SET LOCAL lock_timeout='100ms'`)
		require.NoError(t, err)
		_, err = p.ExecContext(ctx, probe.sql, probe.id)
		require.NoError(t, p.Rollback())
		var pg *pgconn.PgError
		require.ErrorAs(t, err, &pg)
		require.Equal(t, "55P03", pg.Code)
	}
	other, err := h.App().DB().BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = other.ExecContext(ctx, `UPDATE services SET description='unrelated probe' WHERE id=$1`, h.UUID("service-c"))
	require.NoError(t, err)
	require.NoError(t, other.Rollback())
	require.NoError(t, tx.Rollback())
	select {
	case r := <-done:
		require.Empty(t, r.Errors)
		done <- nil
	case <-ctx.Done():
		t.Fatal("update timed out")
	}
	var committed string
	require.NoError(t, h.App().DB().QueryRowContext(ctx, `SELECT description FROM services WHERE id=$1`, h.UUID("service-b")).Scan(&committed))
	require.Equal(t, "atomic visible", committed)
	require.Equal(t, 1, serviceAuditCount(t, h))
	serviceAuditRows(t, h)
}

func TestServiceUpdateAuditDedupeAndAppendOnly(t *testing.T) {
	h := serviceAuditHarness(t)
	e := updateaudit.Event{EventID: uuid.New(), AttemptID: uuid.New(), RequestID: uuid.New(), ActorKind: "human", ActorID: uuid.MustParse(h.UUID("user-a")), HomeOrganizationID: uuid.MustParse(harness.SmokeOrganizationID), AuthoritySource: "current_local_user_organization_at_admission", AuthorityRole: "platform_admin", OrganizationRole: "ORG_MEMBER", ServiceID: uuid.MustParse(h.UUID("service-b")), TargetOrganizationID: uuid.MustParse(h.UUID("org-b")), RequestedFields: updateaudit.Description, Outcome: "committed", Reason: "updated", OccurredAt: time.Now()}
	tx, err := h.App().DB().Begin()
	require.NoError(t, err)
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("audit transaction cleanup failed")
		}
	}()
	require.NoError(t, updateaudit.Append(context.Background(), tx, e))
	require.NoError(t, updateaudit.Append(context.Background(), tx, e))
	changed := e
	changed.RequestedFields = updateaudit.Name
	require.ErrorIs(t, updateaudit.Append(context.Background(), tx, changed), updateaudit.ErrConflict)
	require.NoError(t, tx.Commit())
	require.Equal(t, 1, serviceAuditCount(t, h))
	independent, err := h.App().DB().Begin()
	require.NoError(t, err)
	defer func() {
		if err := independent.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("independent audit transaction cleanup failed")
		}
	}()
	require.NoError(t, updateaudit.Append(context.Background(), independent, e))
	require.ErrorIs(t, updateaudit.Append(context.Background(), independent, changed), updateaudit.ErrConflict)
	require.NoError(t, independent.Commit())
	require.Equal(t, 1, serviceAuditCount(t, h), "cross-connection retries preserve the original row")
	for _, q := range []string{`UPDATE service_update_audit_events SET reason_code='updated'`, `DELETE FROM service_update_audit_events`, `TRUNCATE service_update_audit_events`} {
		_, err := h.App().DB().Exec(q)
		var pg *pgconn.PgError
		require.ErrorAs(t, err, &pg)
		require.Equal(t, "55000", pg.Code)
	}
	_, err = h.App().DB().Exec(`DELETE FROM services WHERE id=$1`, h.UUID("service-b"))
	require.NoError(t, err)
	require.Equal(t, 1, serviceAuditCount(t, h))
	serviceAuditRows(t, h)
}

func TestServiceUpdateAuditInvalidAndCancelledAuthority(t *testing.T) {
	h := serviceAuditHarness(t)
	ikSetAuthority(t, h, "ORG_ADMIN", true)
	app := graphqlapp.App{DB: h.App().DB()}
	before := serviceManagementSnapshot(t, h)
	_, err := app.Mutation().UpdateService(context.Background(), graphql2.UpdateServiceInput{ID: h.UUID("service-b")})
	require.Error(t, err)
	var actor, source, outcome string
	var home, target sql.NullString
	require.NoError(t, h.App().DB().QueryRow(`SELECT actor_kind,authority_source,outcome,home_organization_id,target_organization_id FROM service_update_audit_events`).Scan(&actor, &source, &outcome, &home, &target))
	require.Equal(t, "unknown", actor)
	require.Equal(t, "unknown", source)
	require.Equal(t, "denied", outcome)
	require.False(t, home.Valid)
	require.False(t, target.Valid)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = app.Mutation().UpdateService(ctx, graphql2.UpdateServiceInput{ID: h.UUID("service-b")})
	require.Error(t, err)
	require.Equal(t, 2, serviceAuditCount(t, h), "bounded independent append survives request cancellation")
	valid, cancelValid := context.WithCancel(servicePlatformAdminContext(t, h))
	cancelValid()
	_, err = app.Mutation().UpdateService(valid, graphql2.UpdateServiceInput{ID: h.UUID("service-b")})
	require.Error(t, err)
	require.Equal(t, 3, serviceAuditCount(t, h), "canceled authorized Begin is recorded independently with verified identity")
	var reason string
	require.NoError(t, h.App().DB().QueryRow(`SELECT reason_code FROM service_update_audit_events WHERE actor_kind='human'`).Scan(&reason))
	require.Equal(t, "begin_failed", reason)
	require.Equal(t, before, serviceManagementSnapshot(t, h))
	serviceAuditRows(t, h)
}

// Each authority transition retains the exact signed cookie and durable Session.
// The authority writer and observer hold distinct PostgreSQL connections.
type serviceAdmissionState struct {
	home, role    string
	platformAdmin bool
}

type serviceAdmissionProbe struct {
	h               *harness.Harness
	user, token     string
	session         uuid.UUID
	signatureDigest [sha256.Size]byte
	db              *sql.DB
	observer        *sql.Conn
}

func newServiceAdmissionProbe(t *testing.T, h *harness.Harness) *serviceAdmissionProbe {
	t.Helper()
	probe := &serviceAdmissionProbe{h: h, user: h.UUID("user-a")}
	probe.token = h.GraphQLToken(probe.user)
	probe.signatureDigest = sha256.Sum256([]byte(probe.token))
	token, old, err := authtoken.Parse(probe.token, func(typ authtoken.Type, payload, signature []byte) (bool, bool) {
		if typ != authtoken.TypeSession {
			return false, false
		}
		return h.App().SessionKeyring.Verify(payload, signature)
	})
	require.True(t, err == nil && token != nil && !old, "fixture must hold a current signed Session")
	probe.session = token.ID
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// Fixture transactions and observations use the same database through
	// a separate pool so the in-flight test leaves request connections free.
	probe.db, err = h.OutboundIsolationDB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, probe.db.Close()) })
	probe.observer, err = probe.db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, probe.observer.Close()) })
	return probe
}

func (p *serviceAdmissionProbe) post(ctx context.Context, query string) (stepOrganizationResponse, error) {
	var response stepOrganizationResponse
	body, err := json.Marshal(map[string]string{"query": query})
	if err != nil {
		return response, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.h.URL()+"/api/graphql", bytes.NewReader(body))
	if err != nil {
		return response, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: p.token})
	sent, err := req.Cookie(auth.CookieName)
	if err != nil || sha256.Sum256([]byte(sent.Value)) != p.signatureDigest {
		return response, errors.New("signed Session cookie changed")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return response, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return response, fmt.Errorf("unexpected GraphQL HTTP status %d", resp.StatusCode)
	}
	for _, cookie := range resp.Cookies() {
		if cookie.Name == auth.CookieName {
			return response, errors.New("HTTP response set a new Session cookie")
		}
	}
	err = json.NewDecoder(resp.Body).Decode(&response)
	return response, err
}

func (p *serviceAdmissionProbe) request(t *testing.T, query string) stepOrganizationResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	result, err := p.post(ctx, query)
	require.NoError(t, err)
	return result
}

func (p *serviceAdmissionProbe) durableAuthority(t *testing.T, want serviceAdmissionState) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var got serviceAdmissionState
	var sameSession bool
	require.NoError(t, p.observer.QueryRowContext(ctx, `
		SELECT a.effective_organization_id, a.organization_role, u.role='admin',
		       (SELECT count(*)=1 AND coalesce(bool_and(s.id=$2),false)
		        FROM auth_user_sessions s WHERE s.user_id=u.id)
		FROM users u JOIN user_organization_assignments a ON a.user_id=u.id
		WHERE u.id=$1`, p.user, p.session).Scan(&got.home, &got.role, &got.platformAdmin, &sameSession))
	require.Equal(t, want, got)
	require.True(t, sameSession, "the original persistent Session still belongs to the same User")
	t.Logf("PostgreSQL authority: user=%s Home=%s role=%s PA=%t; durable Session unchanged", p.user, want.home, want.role, want.platformAdmin)
}

func (p *serviceAdmissionProbe) authority(t *testing.T, want serviceAdmissionState) {
	t.Helper()
	identity := p.request(t, `{currentOrganizationContext{userID homeOrganization{id} homeClassification homeOrgRole isPlatformAdmin}}`)
	require.Empty(t, identity.Errors)
	class := "NORMAL"
	if want.home == organization.DefaultOrganizationID {
		class = "DEFAULT"
	}
	require.JSONEq(t, fmt.Sprintf(`{"currentOrganizationContext":{"userID":%q,"homeOrganization":{"id":%q},"homeClassification":%q,"homeOrgRole":%q,"isPlatformAdmin":%t}}`, p.user, want.home, class, want.role, want.platformAdmin), string(identity.Data))
	t.Logf("HTTP 200 and PostgreSQL authority agree: user=%s home=%s class=%s role=%s PA=%t; same durable Session and signed cookie=true", p.user, want.home, class, want.role, want.platformAdmin)
}

func (p *serviceAdmissionProbe) commitAuthority(t *testing.T, before, after serviceAdmissionState) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	writer, err := p.db.Conn(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, writer.Close()) }()
	tx, err := writer.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("authority transaction rollback failed")
		}
	}()
	var writerPID, observerPID int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID))
	require.NoError(t, p.observer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&observerPID))
	require.NotEqual(t, writerPID, observerPID)
	if before.platformAdmin != after.platformAdmin {
		role := "user"
		if after.platformAdmin {
			role = "admin"
		}
		result, err := tx.ExecContext(ctx, `UPDATE users SET role=$2 WHERE id=$1`, p.user, role)
		require.NoError(t, err)
		n, err := result.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
	}
	if before.home != after.home || before.role != after.role {
		result, err := tx.ExecContext(ctx, `
			UPDATE user_organization_assignments
			SET effective_organization_id=$2::uuid,
			    effective_organization_classification=(CASE WHEN $3::ms_oncall_user_organization_role='NONE' THEN 'DEFAULT' ELSE 'NORMAL' END)::ms_oncall_organization_classification,
			    effective_normal_organization_id=CASE WHEN $3='NONE' THEN NULL ELSE $2::uuid END,
			    organization_role=$3,
			    mapping_outcome=(CASE WHEN $3='NONE' THEN 'ZERO' ELSE 'EXACTLY_ONE' END)::ms_oncall_user_organization_mapping_outcome,
			    matched_count=CASE WHEN $3='NONE' THEN 0 ELSE 1 END
			WHERE user_id=$1`, p.user, after.home, after.role)
		require.NoError(t, err)
		n, err := result.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
	}
	require.NoError(t, tx.Commit())
	t.Logf("authority COMMIT completed on backend %d; observing from independent backend %d", writerPID, observerPID)
	p.durableAuthority(t, after)
}

func (p *serviceAdmissionProbe) read(t *testing.T, authority serviceAdmissionState, serviceID, target string, allowed bool) {
	t.Helper()
	result := p.request(t, fmt.Sprintf(`{service(id:%q){id organization{id}}}`, serviceID))
	if allowed {
		require.Empty(t, result.Errors)
		require.JSONEq(t, fmt.Sprintf(`{"service":{"id":%q,"organization":{"id":%q}}}`, serviceID, target), string(result.Data))
	} else {
		require.JSONEq(t, `{"service":null}`, string(result.Data))
		if authority.role == "NONE" {
			require.Len(t, result.Errors, 1)
			require.Contains(t, result.Errors[0].Message, "access denied")
		} else {
			require.Empty(t, result.Errors)
		}
		require.NotContains(t, fmt.Sprint(result.Errors), serviceID)
		require.NotContains(t, fmt.Sprint(result.Errors), target)
	}
	t.Logf("HTTP 200 service target=%s allowed=%t errors=%v", target, allowed, result.Errors)
}

func (p *serviceAdmissionProbe) audit(t *testing.T, authority serviceAdmissionState, serviceID, target, outcome, reason string, exclude ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var actor, actorKind, home, orgRole, effective, source, operation, result, code string
	var actualTarget, actualService sql.NullString
	require.NoError(t, p.observer.QueryRowContext(ctx, `
		SELECT actor_id, actor_kind, home_organization_id, organization_role, authority_role,
		       authority_source, operation, outcome, reason_code, target_organization_id, service_id
		FROM service_update_audit_events
		WHERE event_id::text <> ALL(string_to_array($1,',')) AND ($1='' OR outcome=$2)
		ORDER BY occurred_at DESC,event_id DESC LIMIT 1`, strings.Join(exclude, ","), outcome).
		Scan(&actor, &actorKind, &home, &orgRole, &effective, &source, &operation, &result, &code, &actualTarget, &actualService))
	role := "org_member"
	if authority.platformAdmin {
		role = "platform_admin"
	} else if authority.role == "ORG_ADMIN" {
		role = "org_admin"
	}
	require.Equal(t, p.user, actor)
	require.Equal(t, "human", actorKind)
	require.Equal(t, authority.home, home)
	require.Equal(t, authority.role, orgRole)
	require.Equal(t, role, effective)
	require.Equal(t, "current_local_user_organization_at_admission", source)
	require.Equal(t, "service.update", operation)
	require.Equal(t, outcome, result)
	require.Equal(t, reason, code)
	require.Equal(t, sql.NullString{String: target, Valid: target != ""}, actualTarget)
	require.Equal(t, sql.NullString{String: serviceID, Valid: serviceID != ""}, actualService)
	t.Logf("audit actor=%s home=%s role=%s target=%q operation=%s outcome=%s reason=%s", actor, home, effective, target, operation, result, code)
}

func (p *serviceAdmissionProbe) description(t *testing.T, id string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var description string
	require.NoError(t, p.observer.QueryRowContext(ctx, `SELECT description FROM services WHERE id=$1`, id).Scan(&description))
	return description
}

func (p *serviceAdmissionProbe) update(t *testing.T, authority serviceAdmissionState, serviceID, target, description string, allowed bool) {
	t.Helper()
	before, auditCount := serviceManagementSnapshot(t, p.h), serviceAuditCount(t, p.h)
	previous := p.description(t, serviceID)
	var wait func()
	if !allowed && authority.role == "ORG_ADMIN" {
		wait = p.h.ExpectBackendError("sql: no rows in result set")
	}
	result := p.request(t, serviceAdmissionUpdate(serviceID, description))
	if wait != nil {
		wait()
	}
	if allowed {
		require.Empty(t, result.Errors)
		require.JSONEq(t, `{"updateService":true}`, string(result.Data))
		require.NotEqual(t, previous, description)
		require.Equal(t, description, p.description(t, serviceID))
		servicePlatformAdminOnlyTarget(t, before, serviceManagementSnapshot(t, p.h), serviceID, false)
		require.Equal(t, auditCount+1, serviceAuditCount(t, p.h))
		p.audit(t, authority, serviceID, target, "committed", "updated")
	} else {
		require.Len(t, result.Errors, 1)
		require.Equal(t, harness.QLPath("updateService"), result.Errors[0].Path)
		require.JSONEq(t, `null`, string(result.Data))
		require.Equal(t, before, serviceManagementSnapshot(t, p.h))
		require.Equal(t, previous, p.description(t, serviceID))
		switch authority.role {
		case "NONE":
			require.Contains(t, result.Errors[0].Message, "access denied")
			events := serviceAdmissionAuditEvents(t, serviceAuditRows(t, p.h))
			require.Len(t, events, auditCount+1)
			requireServiceAdmissionDenial(t, events[auditCount], updateaudit.Description)
		case "ORG_ADMIN":
			require.Equal(t, "unexpected error", result.Errors[0].Message)
			require.Equal(t, auditCount+1, serviceAuditCount(t, p.h))
			p.audit(t, authority, "", "", "validation_failed", "target_unavailable")
		default:
			require.Contains(t, result.Errors[0].Message, "access denied")
			require.Equal(t, auditCount+1, serviceAuditCount(t, p.h))
			p.audit(t, authority, "", "", "denied", "authority_denied")
		}
	}
	t.Logf("HTTP 200 updateService target=%s allowed=%t errors=%v; description before=%q after=%q; database snapshot checked", target, allowed, result.Errors, previous, p.description(t, serviceID))
}

func serviceAdmissionUpdate(id, description string) string {
	return fmt.Sprintf(`mutation{updateService(input:{id:%q,description:%q})}`, id, description)
}

func TestServiceUpdateAuditAuthorityTransitions(t *testing.T) {
	adminA := serviceAdmissionState{home: harness.SmokeOrganizationID, role: "ORG_ADMIN"}
	memberA := serviceAdmissionState{home: harness.SmokeOrganizationID, role: "ORG_MEMBER"}
	platformA := serviceAdmissionState{home: harness.SmokeOrganizationID, role: "ORG_ADMIN", platformAdmin: true}
	defaultUser := serviceAdmissionState{home: organization.DefaultOrganizationID, role: "NONE"}
	for _, tc := range []struct {
		name                                           string
		before, after                                  serviceAdmissionState
		beforeRead, afterRead, beforeWrite, afterWrite [2]bool
	}{
		{"RoleDemotion", adminA, memberA, [2]bool{true, false}, [2]bool{true, false}, [2]bool{true, false}, [2]bool{}},
		{"RolePromotion", memberA, adminA, [2]bool{true, false}, [2]bool{true, false}, [2]bool{}, [2]bool{true, false}},
		{"NormalToNormal", adminA, serviceAdmissionState{role: "ORG_ADMIN"}, [2]bool{true, false}, [2]bool{false, true}, [2]bool{true, false}, [2]bool{false, true}},
		{"NormalToDefault", adminA, defaultUser, [2]bool{true, false}, [2]bool{}, [2]bool{true, false}, [2]bool{}},
		{"DefaultToNormal", defaultUser, adminA, [2]bool{}, [2]bool{true, false}, [2]bool{}, [2]bool{true, false}},
		{"PlatformAdminRemoval", platformA, adminA, [2]bool{true, true}, [2]bool{true, false}, [2]bool{true, true}, [2]bool{true, false}},
		{"PlatformAdminGrant", adminA, platformA, [2]bool{true, false}, [2]bool{true, true}, [2]bool{true, false}, [2]bool{true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := serviceAuditHarness(t)
			t.Cleanup(func() { serviceAuditRows(t, h) })
			if tc.name == "RoleDemotion" {
				ikSetAuthority(t, h, tc.before.role, tc.before.platformAdmin)
			}
			p := newServiceAdmissionProbe(t, h)
			if tc.after.home == "" {
				tc.after.home = h.UUID("org-b")
			}
			if tc.name == "RoleDemotion" || tc.before == memberA {
				p.durableAuthority(t, tc.before)
			} else {
				p.commitAuthority(t, memberA, tc.before)
			}
			p.authority(t, tc.before)
			targets := [2]string{harness.SmokeOrganizationID, h.UUID("org-b")}
			services := [2]string{h.UUID("service-a"), h.UUID("service-b")}
			for i, target := range targets {
				p.read(t, tc.before, services[i], target, tc.beforeRead[i])
				p.update(t, tc.before, services[i], target, "before authority change", tc.beforeWrite[i])
			}
			p.commitAuthority(t, tc.before, tc.after)
			p.authority(t, tc.after)
			for i, target := range targets {
				p.read(t, tc.after, services[i], target, tc.afterRead[i])
				p.update(t, tc.after, services[i], target, "after authority change", tc.afterWrite[i])
			}
			if tc.name == "PlatformAdminGrant" {
				before, auditCount := serviceManagementSnapshot(t, h), serviceAuditCount(t, h)
				result := p.request(t, fmt.Sprintf(`mutation{updateService(input:{id:%q,description:"cross-organization side effect",escalationPolicyID:%q})}`, services[1], h.UUID("policy-a")))
				require.Len(t, result.Errors, 1)
				require.Equal(t, "deletion safety is unavailable", result.Errors[0].Message)
				require.Equal(t, "DELETION_UNAVAILABLE", result.Errors[0].Extensions["code"])
				require.JSONEq(t, `null`, string(result.Data))
				require.Equal(t, before, serviceManagementSnapshot(t, h))
				require.Equal(t, auditCount+1, serviceAuditCount(t, h))
				// UpdateService currently classifies the typed relationship
				// guard rejection as a failed transaction.
				p.audit(t, tc.after, services[1], targets[1], "tx_failed", "write_failed")
				t.Logf("HTTP 200 PlatformAdmin cross-organization reference rejected; database snapshot unchanged: %v", result.Errors)
			}
		})
	}
}

func TestServiceUpdateAuditAuthorityInFlight(t *testing.T) {
	h := serviceAuditHarness(t)
	t.Cleanup(func() { serviceAuditRows(t, h) })
	p := newServiceAdmissionProbe(t, h)
	admin := serviceAdmissionState{home: harness.SmokeOrganizationID, role: "ORG_ADMIN"}
	member := serviceAdmissionState{home: admin.home, role: "ORG_MEMBER"}
	id := h.UUID("service-a")
	p.commitAuthority(t, member, admin)
	p.authority(t, admin)
	p.read(t, admin, id, admin.home, true)
	p.update(t, admin, id, admin.home, "before in-flight transition", true)

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	blocker, err := p.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		if err := blocker.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("Service row blocker rollback failed")
		}
	}()
	var blockerPID int
	require.NoError(t, blocker.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM services WHERE id=$1 FOR UPDATE`, id).Scan(&blockerPID))
	type attempt struct {
		response stepOrganizationResponse
		err      error
	}
	start := func(description string) (*attempt, <-chan struct{}) {
		result := new(attempt)
		done := make(chan struct{})
		go func() {
			defer close(done)
			result.response, result.err = p.post(ctx, serviceAdmissionUpdate(id, description))
		}()
		return result, done
	}
	join := func(done <-chan struct{}) {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("in-flight HTTP request did not finish")
		}
	}
	a, aDone := start("admitted before demotion")
	defer join(aDone)

	var waitingPID int
	require.Eventually(t, func() bool {
		// This is the scoped SELECT FOR UPDATE issued by the UpdateService
		// resolver after admission and its mutation authorization check.
		err := p.observer.QueryRowContext(ctx, `
			SELECT pid FROM pg_stat_activity
			WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
			  AND wait_event_type='Lock' AND query LIKE '%FROM services s%'
			  AND query LIKE '%WHERE s.id = $1 AND s.organization_id = $2%'
			  AND query LIKE '%FOR UPDATE%'`, blockerPID).Scan(&waitingPID)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	t.Logf("Request A passed admission and its business authorization gate; scoped Service row SELECT FOR UPDATE on backend %d blocked by %d", waitingPID, blockerPID)

	p.commitAuthority(t, admin, member)
	// The production HTTP stack serializes resolver execution per Session
	// after composing authority. Observe B's canonical admission query
	// independently while A still occupies that Session's resolver slot.
	admissionBlocker, err := p.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		if err := admissionBlocker.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("admission blocker rollback failed")
		}
	}()
	var admissionBlockerPID int
	require.NoError(t, admissionBlocker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&admissionBlockerPID))
	_, err = admissionBlocker.ExecContext(ctx, `LOCK TABLE user_organization_assignments IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)

	b, bDone := start("post-commit request B must not write")
	defer join(bDone)
	var bPID int
	require.Eventually(t, func() bool {
		err := p.observer.QueryRowContext(ctx, `
			SELECT pid FROM pg_stat_activity
			WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
			  AND wait_event_type='Lock'
			  AND query LIKE '%SELECT u.id, u.role, o.id, o.classification, a.organization_role%'
			  AND query LIKE '%JOIN public.user_organization_assignments a%'`, admissionBlockerPID).Scan(&bPID)
		return err == nil
	}, 4*time.Second, 10*time.Millisecond)
	require.NoError(t, admissionBlocker.Rollback())
	require.Eventually(t, func() bool {
		var complete bool
		err := p.observer.QueryRowContext(ctx, `
			SELECT state='idle' AND query LIKE '%SELECT u.id, u.role, o.id, o.classification, a.organization_role%'
			FROM pg_stat_activity WHERE pid=$1 AND datname=current_database()`, bPID).Scan(&complete)
		return err == nil && complete
	}, 4*time.Second, 10*time.Millisecond)
	select {
	case <-aDone:
		t.Fatal("Request A finished before blocker release")
	case <-bDone:
		t.Fatal("Request B completed while the same Session's Request A was still blocked")
	default:
	}
	require.Equal(t, "before in-flight transition", p.description(t, id))
	require.Equal(t, 1, serviceAuditCount(t, h), "only the baseline update is visible")
	var priorEvents string
	require.NoError(t, p.observer.QueryRowContext(ctx, `SELECT string_agg(event_id::text,',') FROM service_update_audit_events`).Scan(&priorEvents))
	before := serviceManagementSnapshot(t, h)
	t.Logf("Request B's post-COMMIT admission SELECT completed on backend %d while Request A remained blocked; B awaits the same-Session resolver slot", bPID)

	require.NoError(t, blocker.Rollback())
	select {
	case <-aDone:
	case <-ctx.Done():
		t.Fatal("Request A did not complete after releasing its Service row lock")
	}
	require.NoError(t, a.err)
	require.Empty(t, a.response.Errors)
	require.JSONEq(t, `{"updateService":true}`, string(a.response.Data))
	select {
	case <-bDone:
	case <-ctx.Done():
		t.Fatal("Request B did not complete after Request A released the Session resolver slot")
	}
	require.NoError(t, b.err)
	require.Len(t, b.response.Errors, 1)
	require.Contains(t, b.response.Errors[0].Message, "access denied")
	require.Equal(t, harness.QLPath("updateService"), b.response.Errors[0].Path)
	require.JSONEq(t, `null`, string(b.response.Data))
	require.Equal(t, "admitted before demotion", p.description(t, id))
	servicePlatformAdminOnlyTarget(t, before, serviceManagementSnapshot(t, h), id, false)
	require.Equal(t, 3, serviceAuditCount(t, h))
	p.audit(t, admin, id, admin.home, "committed", "updated", priorEvents)
	p.audit(t, member, "", "", "denied", "authority_denied", priorEvents)
	p.authority(t, member)
	p.read(t, member, id, member.home, true)
	t.Log("Request A HTTP 200 committed under its original Admin authority; Request B HTTP 200 denied under the new Member authority and made no business change")
}
