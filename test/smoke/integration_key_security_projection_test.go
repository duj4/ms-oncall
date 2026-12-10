package smoke

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/config"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/email"
	"github.com/target/goalert/notification/nfymsg"
	"github.com/target/goalert/notification/webhook"
	"github.com/target/goalert/permission"
)

func TestIntegrationKeySecurityProjection(t *testing.T) {
	f := newPersonalFixture(t)
	type call func(*testing.T, string) personalResult
	human := func(actor string) call {
		return func(t *testing.T, query string) personalResult { return f.human(t, actor, query) }
	}
	machine := func(token string) call {
		return func(t *testing.T, query string) personalResult { return f.gql(t, token, query) }
	}
	admin, member := f.issue(t, "oa", nil), f.issue(t, "om", nil)
	orgA, orgB := f.h.UUID("s2-org-a"), f.h.UUID("s2-org-b")
	serviceA, serviceB := f.h.UUID("svc-a"), f.h.UUID("svc-b")
	create := func(service, name string) string {
		return fmt.Sprintf(`mutation{key:createIntegrationKey(input:{serviceID:%q,name:%q,type:generic}){id auditResourceID href}}`, service, name)
	}
	type key struct {
		ID, AuditResourceID, Href string
	}
	load := func(t *testing.T, response personalResult) key {
		t.Helper()
		response.requireOK(t, "key")
		require.Equal(t, "no-store", response.cacheControl)
		var result key
		require.NoError(t, json.Unmarshal(response.data["key"], &result))
		require.Equal(t, result.ID, result.AuditResourceID)
		return result
	}
	read := func(id string) string {
		return fmt.Sprintf(`query{key:integrationKey(id:%q){...Management}} fragment Management on IntegrationKey{id auditResourceID href}`, id)
	}
	nestedRead := func(id string) string {
		return fmt.Sprintf(`{service(id:%q){integrationKeys{id href}}}`, id)
	}
	revoke := func(id string) string { return fmt.Sprintf(`mutation{revokeIntegrationKey(id:%q)}`, id) }
	remove := func(id string) string {
		return fmt.Sprintf(`mutation{deleteAll(input:[{type:integrationKey,id:%q}])}`, id)
	}
	seed := load(t, human("oa")(t, create(serviceA, "Issued by another administrator")))
	seedCredential := s2Scalar(t, f.s2Fixture, "SELECT id::text FROM integration_keys WHERE audit_resource_id=$1", seed.ID)
	require.NotEqual(t, seed.ID, seedCredential)
	require.Contains(t, seed.Href, seedCredential)

	for _, caller := range []call{human("om"), machine(member.Token), human("od"), func(t *testing.T, q string) personalResult {
		return personalCall(t, f, "/api/graphql", "", q, nil, nil)
	}, machine(seedCredential)} {
		for _, query := range []string{read(seed.ID), "{integrationKeys{pageInfo{hasNextPage}}}", nestedRead(serviceA),
			create(serviceA, "Denied"), revoke(seed.ID), remove(seed.ID)} {
			got := caller(t, query)
			require.True(t, got.errors > 0 || got.status == http.StatusUnauthorized || got.status == http.StatusForbidden)
			require.NotContains(t, string(got.raw), seedCredential)
		}
	}

	for _, actor := range []string{"oa", "paa", "pd0"} {
		t.Run(actor, func(t *testing.T) {
			pk := admin
			if actor != "oa" {
				pk = f.issue(t, actor, nil)
			}
			for _, scope := range []struct{ service, org, policy string }{
				{serviceA, orgA, f.h.UUID("ep-a")}, {serviceB, orgB, f.h.UUID("ep-b")},
			} {
				if actor == "oa" && scope.org == orgB {
					for _, caller := range []call{human(actor), machine(pk.Token)} {
						caller(t, create(scope.service, "Denied foreign")).requireDenied(t)
					}
					continue
				}
				previous := load(t, human(actor)(t, create(scope.service, "Previously issued "+actor)))
				for range 2 {
					require.Equal(t, previous, load(t, machine(pk.Token)(t, read(previous.ID))))
				}
				r := machine(pk.Token)(t, nestedRead(scope.service))
				r.requireOK(t, "service")
				require.Contains(t, string(r.data["service"]), previous.ID)
				issued := load(t, machine(pk.Token)(t, create(scope.service, "Personal API provisioning "+actor)))
				credential := s2Scalar(t, f.s2Fixture, "SELECT id::text FROM integration_keys WHERE audit_resource_id=$1", issued.ID)
				require.Contains(t, issued.Href, credential)
				require.NotEqual(t, credential, issued.ID)
				require.Equal(t, issued, load(t, human(actor)(t, read(issued.ID))))
				require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
					WHERE operation='integration_key.create' AND outcome='committed' AND actor_kind='machine'
					AND target_id=$1 AND actor_id=$2 AND represented_human_id=$3 AND target_organization_id=$4
					AND parent_id=$5 AND authority_source='personal_key_current_local_authority'`,
					issued.ID, pk.Key.ID, f.h.UUID(actor), scope.org, scope.service))

				target := ""
				if actor != "oa" {
					target = fmt.Sprintf("targetOrganizationID:%q,", scope.org)
				}
				created := machine(pk.Token)(t, fmt.Sprintf(`mutation{createService(input:{
					%sname:%q,escalationPolicyID:%q,
					newIntegrationKeys:[{name:"First",type:generic},{name:"Second",type:grafana}]})
					{id organization{id} integrationKeys{id href}}}`, target, "Nested provisioning "+actor+" "+scope.org[:8], scope.policy))
				if created.errors != 0 {
					var envelope struct {
						Errors []struct {
							Message string
							Path    []any
						}
					}
					require.NoError(t, json.Unmarshal(created.raw, &envelope))
					t.Fatalf("nested service provision: %+v", envelope.Errors)
				}
				created.requireOK(t, "createService")
				var parent struct {
					ID              string
					Organization    struct{ ID string }
					IntegrationKeys []key
				}
				require.NoError(t, json.Unmarshal(created.data["createService"], &parent))
				require.Equal(t, scope.org, parent.Organization.ID)
				require.Len(t, parent.IntegrationKeys, 2)
				require.Equal(t, "2", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
					WHERE operation='integration_key.create' AND outcome='committed' AND actor_kind='machine'
					AND actor_id=$1 AND represented_human_id=$2 AND target_organization_id=$3 AND parent_id=$4`,
					pk.Key.ID, f.h.UUID(actor), scope.org, parent.ID))
				before := a12BusinessSnapshot(t, f.s2Fixture)
				failures := []string{
					fmt.Sprintf(`mutation{createService(input:{%sname:"Rollback",newEscalationPolicy:{name:"Rollback EP"},
						newIntegrationKeys:[{name:"Valid",type:generic},{name:"Invalid",type:generic,lifetimeDays:181}]}){id}}`, target),
					fmt.Sprintf(`mutation{createService(input:{%sname:"Child conflict",escalationPolicyID:%q,
						newIntegrationKeys:[{name:"Wrong parent",type:generic,serviceID:%q}]}){id}}`, target, scope.policy, scope.service),
				}
				if actor != "oa" {
					failures = append(failures, fmt.Sprintf(`mutation{createService(input:{name:"Missing target",escalationPolicyID:%q,
						newIntegrationKeys:[{name:"Valid",type:generic}]}){id}}`, scope.policy))
				}
				for _, query := range failures {
					machine(pk.Token)(t, query).requireDenied(t)
					require.Equal(t, before, a12BusinessSnapshot(t, f.s2Fixture))
				}
				if actor == "pd0" {
					machine(pk.Token)(t, "{integrationKeys{pageInfo{hasNextPage}}}").requireDenied(t)
					machine(pk.Token)(t, revoke(issued.ID)).requireDenied(t)
				}
			}
		})
	}

	t.Run("selectors", func(t *testing.T) {
		own := machine(admin.Token)
		own(t, read(seedCredential)).requireDenied(t)
		own(t, remove(seedCredential)).requireDenied(t)
		otherID := uuid.NewString()
		// ID and audit_resource_id are unique individually. Make the same
		// UUID address different rows in the two explicit namespaces.
		s2Exec(t, f.s2Fixture, `INSERT INTO integration_keys(id,audit_resource_id,service_id,name,type)
			VALUES($1,$2,$3,'Collision key','generic')`, seed.ID, otherID, serviceB)
		require.Equal(t, seed, load(t, own(t, read(seed.ID))))
		own(t, read(otherID)).requireDenied(t)
		req := func(input string) personalResult {
			return own(t, "{integrationKeys(input:{"+input+"}){nodes{id}pageInfo{endCursor hasNextPage}}}")
		}
		for _, input := range []string{
			fmt.Sprintf("search:%q", seedCredential),
			fmt.Sprintf("search:%q,omit:[%q]", seed.ID, seed.ID),
		} {
			r := req(input)
			r.requireOK(t, "integrationKeys")
			require.Contains(t, string(r.raw), `"nodes":[]`)
		}
		r := req(fmt.Sprintf("search:%q,omit:[%q]", seed.ID, seedCredential))
		r.requireOK(t, "integrationKeys")
		require.Contains(t, string(r.raw), "integration-key-v1:"+seed.ID)
		require.NotContains(t, string(r.raw), seedCredential)
		r = f.gql(t, member.Token, fmt.Sprintf(`{services(input:{search:%q}){nodes{id}}}`, "token="+seedCredential))
		require.NotContains(t, string(r.raw), serviceA)
		require.NotContains(t, string(r.raw), seedCredential)
		memberRead := f.gql(t, member.Token, fmt.Sprintf(`{service(id:%q){id}}`, serviceA))
		memberRead.requireOK(t, "service")
		// Credential authentication still selects the other row's service.
		lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, "/api/v2/generic/incoming", seed.ID,
			`{"summary":"Namespace check"}`, true).requireCode(t, http.StatusNoContent)
		require.Equal(t, serviceB, s2Scalar(t, f.s2Fixture, "SELECT service_id::text FROM alerts WHERE summary='Namespace check'"))
		for range 2 {
			own(t, revoke(seed.ID)).requireOK(t, "revokeIntegrationKey")
		}
		require.Equal(t, seed, load(t, own(t, read(seed.ID))))
		require.Equal(t, "true", s2Scalar(t, f.s2Fixture, "SELECT (revoked_at IS NULL)::text FROM integration_keys WHERE audit_resource_id=$1", otherID))

		preview := own(t, fmt.Sprintf(`{deletionPreview(input:{operation:DELETE_RESOURCES,
			targets:[{type:INTEGRATION_KEY,id:%q}]}){impactVersion complete targets{id}}}`, seed.ID))
		preview.requireOK(t, "deletionPreview")
		var plan struct {
			ImpactVersion string
			Complete      bool
			Targets       []struct{ ID string }
		}
		require.NoError(t, json.Unmarshal(preview.data["deletionPreview"], &plan))
		require.True(t, plan.Complete)
		require.Len(t, plan.Targets, 1)
		require.Equal(t, seed.ID, plan.Targets[0].ID)
		foreign, missing := own(t, remove(otherID)), own(t, remove(uuid.NewString()))
		foreign.requireDenied(t)
		missing.requireDenied(t)
		require.JSONEq(t, string(missing.raw), string(foreign.raw))
		own(t, fmt.Sprintf(`mutation{deleteAll(input:[{type:integrationKey,id:%q},{type:integrationKey,id:%q}],
			confirmation:{expectedImpactVersion:%q,acknowledgeImpacts:true})}`, seed.ID, otherID, plan.ImpactVersion)).requireDenied(t)
		mixed := f.human(t, "oa", fmt.Sprintf(`mutation{deleteAll(input:[{type:integrationKey,id:%q},{type:service,id:%q}],
			confirmation:{expectedImpactVersion:%q,acknowledgeImpacts:true})}`, seed.ID, serviceA, plan.ImpactVersion))
		mixed.requireDenied(t)
		require.Equal(t, "1", s2Scalar(t, f.s2Fixture, "SELECT count(*)::text FROM services WHERE id=$1", serviceA))
		own(t, nativeWithConfirmation(remove(seed.ID), plan.ImpactVersion)).requireOK(t, "deleteAll")
		own(t, remove(seed.ID)).requireDenied(t)
		require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM integration_key_delete_audit_events
			WHERE root_resource_id=$1 AND outcome='committed' AND actor_kind='machine' AND actor_id=$2 AND represented_human_id=$3`,
			seed.ID, admin.Key.ID, f.h.UUID("oa")))
	})

	t.Run("independent lifetimes", func(t *testing.T) {
		for _, mode := range []string{"revoke", "permanent", "expired"} {
			t.Run(mode, func(t *testing.T) {
				pk := f.issue(t, "oa", nil)
				issued := load(t, f.gql(t, pk.Token, create(serviceA, "Issuer "+mode)))
				u, err := url.Parse(issued.Href)
				require.NoError(t, err)
				credential := u.Query().Get("token")
				require.NotEmpty(t, credential)
				switch mode {
				case "revoke":
					f.human(t, "oa", fmt.Sprintf(`mutation{revokePersonalKey(id:%q)}`, pk.Key.ID)).requireOK(t, "revokePersonalKey")
				case "permanent":
					s2Exec(t, f.s2Fixture, "UPDATE user_organization_assignments SET organization_role='ORG_MEMBER' WHERE user_id=$1", f.h.UUID("oa"))
					s2Exec(t, f.s2Fixture, "UPDATE user_organization_assignments SET organization_role='ORG_ADMIN' WHERE user_id=$1", f.h.UUID("oa"))
				case "expired":
					s2Exec(t, f.s2Fixture, "UPDATE personal_key_test_clock SET decision_at=$1", pk.Key.ExpiresAt)
				}
				for _, query := range []string{read(issued.ID), create(serviceA, "Unavailable")} {
					require.Equal(t, http.StatusUnauthorized, f.gql(t, pk.Token, query).status)
				}
				lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, "/api/v2/generic/incoming", credential,
					fmt.Sprintf(`{"summary":%q}`, "Issuer "+mode+" unavailable"), true).requireCode(t, http.StatusNoContent)
			})
		}
	})
}

func TestIntegrationKeyHistoryProjection(t *testing.T) {
	f := newPersonalFixture(t)
	admin, member := f.issue(t, "oa", nil), f.issue(t, "om", nil)
	service := f.h.UUID("svc-a")
	credential, managementID := uuid.NewString(), uuid.NewString()
	const keyName = "Synthetic integration label"
	s2Exec(t, f.s2Fixture, `INSERT INTO integration_keys(id,audit_resource_id,service_id,name,type)
		VALUES($1,$2,$3,$4,'generic')`, credential, managementID, service, keyName)
	lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, "/api/v2/generic/incoming", credential,
		`{"summary":"Integration history projection","dedup":"managed-history"}`, true).requireCode(t, http.StatusNoContent)
	alertID := s2Scalar(t, f.s2Fixture, "SELECT id::text FROM alerts WHERE summary='Integration history projection'")
	lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, "/api/v2/generic/incoming", credential,
		`{"action":"close","dedup":"managed-history"}`, true).requireCode(t, http.StatusNoContent)
	alertHistory := fmt.Sprintf(`{alert(id:%s){recentEvents{nodes{message}}}}`, alertID)
	serviceHistory := fmt.Sprintf(`{service(id:%q){recentEvents{nodes{message}}}}`, service)
	for _, query := range []string{alertHistory, serviceHistory} {
		for _, reply := range []personalResult{f.human(t, "om", query), f.gql(t, member.Token, query)} {
			require.Zero(t, reply.errors)
			require.Contains(t, string(reply.raw), "Generic API integration")
			require.NotContains(t, string(reply.raw), keyName)
			require.NotContains(t, string(reply.raw), credential)
			require.NotContains(t, string(reply.raw), managementID)
		}
		for _, reply := range []personalResult{f.human(t, "oa", query), f.gql(t, admin.Token, query)} {
			require.Zero(t, reply.errors)
			require.Contains(t, string(reply.raw), keyName)
			require.NotContains(t, string(reply.raw), credential)
		}
	}
	var logID int
	db := f.h.App().DB()
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT id FROM alert_logs
		WHERE alert_id=$1 AND event='closed'`, alertID).Scan(&logID))
	e, err := f.h.App().AlertLogStore.FindOne(permission.SystemContext(t.Context(), "IntegrationHistoryTest"), logID)
	require.NoError(t, err)
	checkIntegrationStatusDelivery(t, e, service, keyName, credential, managementID)

	// The status send pipeline and its serializers consume Entry.String. The
	// persisted historical row keeps the safe reference after a Key disappears.
	s2Exec(t, f.s2Fixture, "DELETE FROM integration_keys WHERE audit_resource_id=$1", managementID)
	reply := f.gql(t, admin.Token, alertHistory)
	require.Zero(t, reply.errors)
	require.Contains(t, string(reply.raw), "Closed via integration")
	require.NotContains(t, string(reply.raw), keyName)
	require.Equal(t, "1", s2Scalar(t, f.s2Fixture, "SELECT count(*)::text FROM alert_logs WHERE id=$1 AND sub_integration_key_audit_id=$2", logID, managementID))
	foreignManagementID := uuid.NewString()
	s2Exec(t, f.s2Fixture, `INSERT INTO integration_keys(id,audit_resource_id,service_id,name,type)
		VALUES($1,$2,$3,'Other Service private Key','grafana')`, uuid.NewString(), foreignManagementID, f.h.UUID("svc-b"))
	s2Exec(t, f.s2Fixture, `INSERT INTO alert_logs(alert_id,event,message,sub_type,sub_integration_key_audit_id)
		VALUES($1,'closed','','integration_key',$2)`, alertID, foreignManagementID)
	pa := f.human(t, "paa", alertHistory)
	require.Zero(t, pa.errors)
	require.Equal(t, 2, strings.Count(string(pa.raw), "Closed via integration"))
	require.NotContains(t, string(pa.raw), "Other Service private Key")
	require.NotContains(t, string(pa.raw), foreignManagementID)

	foreign := f.human(t, "ba", alertHistory)
	require.NotContains(t, string(foreign.raw), keyName)
	require.NotContains(t, string(foreign.raw), credential)
	require.NotContains(t, string(foreign.raw), "Closed via")
	if foreign.errors == 0 {
		require.Equal(t, "null", string(foreign.data["alert"]))
	}
}

func TestIntegrationKeySecurityProjectionBrowser(t *testing.T) {
	f := newPersonalFixture(t)
	require.NotEmpty(t, os.Getenv("INTEGRATION_KEY_CHROMIUM"))
	credential := uuid.NewString()
	s2Exec(t, f.s2Fixture, `INSERT INTO integration_keys(id,service_id,name,type)
		VALUES($1,$2,'Browser Key','generic'),($3,$4,'Foreign Browser Key','generic')`,
		credential, f.h.UUID("svc-a"), uuid.NewString(), f.h.UUID("svc-b"))
	input, err := json.Marshal(map[string]string{
		"url": f.h.URL(), "cookieName": auth.CookieName, "admin": f.tokens["oa"],
		"member": f.tokens["om"], "serviceID": f.h.UUID("svc-a"), "credential": credential,
		"platform": f.tokens["paa"], "foreignService": f.h.UUID("svc-b"),
		"foreignServiceName": s2Scalar(t, f.s2Fixture, "SELECT name FROM services WHERE id=$1", f.h.UUID("svc-b")),
		"foreignOrg":         s2Scalar(t, f.s2Fixture, "SELECT display_name FROM organizations WHERE id=$1", f.h.UUID("s2-org-b")),
	})
	require.NoError(t, err)
	browser := exec.CommandContext(t.Context(), "node", "testdata/integration-key-security-projection-browser.cjs")
	browser.Stdin = bytes.NewReader(input)
	output, err := browser.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
}

type projectionRoundTrip func(*http.Request) (*http.Response, error)

func (fn projectionRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

type projectionSigningCredential struct{ value webhook.GatewayCredential }

func (c projectionSigningCredential) GatewayCredential(context.Context) (webhook.GatewayCredential, error) {
	return c.value, nil
}

type projectionMailbox chan string

func (m projectionMailbox) NewSession(*smtp.Conn) (smtp.Session, error) { return m, nil }
func (m projectionMailbox) Reset()                                      {}
func (m projectionMailbox) Logout() error                               { return nil }
func (m projectionMailbox) Mail(string, *smtp.MailOptions) error        { return nil }
func (m projectionMailbox) Rcpt(string, *smtp.RcptOptions) error        { return nil }
func (m projectionMailbox) Data(r io.Reader) error {
	data, err := io.ReadAll(r)
	if err == nil {
		m <- string(data)
	}
	return err
}

func checkIntegrationStatusDelivery(t *testing.T, e *alertlog.Entry, serviceID string, forbidden ...string) {
	t.Helper()
	ctx := t.Context()
	status := notification.AlertStatus{
		Base:          nfymsg.Base{ID: uuid.NewString()},
		AlertID:       e.AlertID(),
		ServiceID:     serviceID,
		Summary:       "Synthetic history event",
		LogEntry:      e.String(ctx),
		NewAlertState: notification.AlertStateClosed,
	}
	require.Equal(t, "Closed via Generic API integration", status.LogEntry)
	check := func(wire string) {
		t.Helper()
		require.Contains(t, wire, status.LogEntry)
		for _, secret := range forbidden {
			require.NotContains(t, wire, secret)
		}
	}
	const gatewayOrigin = "https://gateway.example.invalid"
	matcher, err := webhook.NewGatewayTargetMatcher(gatewayOrigin)
	require.NoError(t, err)
	signerSecret := bytes.Repeat([]byte{0x62}, 32)
	credential, err := webhook.NewGatewayCredential(uuid.NewString(), signerSecret)
	require.NoError(t, err)
	signer, err := webhook.NewGatewaySigner(matcher, uuid.NewString(), projectionSigningCredential{credential})
	require.NoError(t, err)
	var cfg config.Config
	cfg.General.PublicURL = "https://core.example.invalid"
	for _, gateway := range []bool{false, true} {
		destination := "https://ordinary.example.invalid/synthetic"
		if gateway {
			destination = gatewayOrigin + "/v1/goalert/contact-method/mso1_" +
				base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x34}, 32))
		}
		status.Dest = webhook.NewWebhookDest(destination)
		var delivered bool
		client := &http.Client{Transport: projectionRoundTrip(func(r *http.Request) (*http.Response, error) {
			delivered = true
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			check(string(body))
			var wire struct {
				Type, LogEntry, AlertState, GoAlertURL string
				AlertID                                int
			}
			require.NoError(t, json.Unmarshal(body, &wire))
			require.Equal(t, "AlertStatus", wire.Type)
			require.Equal(t, status.AlertID, wire.AlertID)
			require.Equal(t, status.LogEntry, wire.LogEntry)
			if gateway {
				require.Contains(t, r.Header.Get("Authorization"), "MSOnCall-HMAC-SHA256")
				require.Equal(t, "Closed", wire.AlertState)
				require.Empty(t, wire.GoAlertURL)
			} else {
				require.Empty(t, r.Header.Get("Authorization"))
				require.NotEmpty(t, wire.GoAlertURL)
			}
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		})}
		_, err := webhook.NewSenderWithGatewaySigner(ctx, client, signer).SendMessage(cfg.Context(ctx), status)
		require.NoError(t, err)
		require.True(t, delivered)
	}

	mailbox := make(projectionMailbox, 1)
	smtpServer := smtp.NewServer(mailbox)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- smtpServer.Serve(listener) }()
	t.Cleanup(func() {
		require.NoError(t, smtpServer.Close())
		require.NoError(t, <-done)
	})
	cfg.SMTP.Address = listener.Addr().String()
	cfg.SMTP.From = "sender@example.invalid"
	cfg.SMTP.DisableTLS = true
	status.Dest = email.NewEmailDest("recipient@example.invalid")
	_, err = email.NewSender(ctx).SendMessage(cfg.Context(ctx), status)
	require.NoError(t, err)
	select {
	case body := <-mailbox:
		check(body)
	case <-time.After(5 * time.Second):
		t.Fatal("Status email did not arrive at the private SMTP fixture")
	}
}
