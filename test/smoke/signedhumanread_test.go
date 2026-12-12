package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/test/smoke/harness"
)

type signedReadFixture struct {
	h        *harness.Harness
	tokens   map[string]string
	secrets  []string
	orgs     map[string]string
	owners   map[string]string
	alerts   map[string]int
	messages map[string]string
	events   map[string][]int
}

func newSignedReadFixture(t *testing.T) *signedReadFixture {
	t.Helper()
	h := harness.NewHarness(t, "", "")
	t.Cleanup(h.Close)
	pauseStepOrganizationEngine(t, h)
	h.IgnoreErrorsWith("sql: no rows in result set")
	f := &signedReadFixture{
		h: h, tokens: make(map[string]string), owners: make(map[string]string),
		orgs:     map[string]string{"a": harness.SmokeOrganizationID, "b": h.UUID("signed-read-org-b")},
		alerts:   map[string]int{"a1": 11, "a2": 12, "b1": 21, "b2": 22},
		messages: make(map[string]string), events: make(map[string][]int),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := h.App().DB().ExecContext(ctx, query, args...)
		require.NoError(t, err)
	}
	exec("INSERT INTO organizations(id,classification,display_name,canonical_name) VALUES ($1,'NORMAL','Signed Read B','signed.read.b')", f.orgs["b"])
	exec("INSERT INTO normal_organizations(organization_id,organization_classification,corporate_mapping_key,iana_time_zone) VALUES ($1,'NORMAL','signed:read:b','Etc/UTC')", f.orgs["b"])
	for _, actor := range []struct{ id, side, role, orgRole string }{
		{"member-a", "a", "user", "ORG_MEMBER"}, {"admin-a", "a", "user", "ORG_ADMIN"},
		{"pa-a", "a", "admin", "ORG_MEMBER"}, {"member-b", "b", "user", "ORG_MEMBER"},
		{"admin-b", "b", "user", "ORG_ADMIN"},
		{"a1", "a", "user", "ORG_MEMBER"}, {"a2", "a", "user", "ORG_MEMBER"},
		{"b1", "b", "user", "ORG_MEMBER"}, {"b2", "b", "user", "ORG_MEMBER"},
	} {
		name := "Signed Actor " + actor.id
		if len(actor.id) == 2 {
			name = "Signed Person " + actor.id
		}
		id := h.UUID("signed-user-" + actor.id)
		exec("INSERT INTO users(id,name,email,role) VALUES($1,$2,'',$3)", id, name, actor.role)
		exec("INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count) VALUES($1,$2,'NORMAL',$2,$3,'EXACTLY_ONE',now(),'signed-read-test',1)", id, f.orgs[actor.side], actor.orgRole)
		f.owners[id] = f.orgs[actor.side]
		f.tokens[actor.id] = h.GraphQLToken(id)
	}
	for _, side := range []string{"a", "b"} {
		policy := h.UUID("signed-policy-" + side)
		exec("INSERT INTO escalation_policies(id,organization_id,name) VALUES($1,$2,$3)", policy, f.orgs[side], "Signed Policy "+side)
		address := "signed-read-private-" + side + "@example.invalid"
		f.secrets = append(f.secrets, address)
		c9InsertCM(t, h, "signed-cm-"+side, "signed-user-"+side+"1", "builtin-smtp-email", "email_address", address, true)
		for i := 1; i <= 2; i++ {
			name := fmt.Sprintf("%s%d", side, i)
			service := h.UUID("signed-service-" + name)
			key := h.UUID("signed-key-" + name)
			f.secrets = append(f.secrets, key)
			f.owners[service] = f.orgs[side]
			exec("INSERT INTO services(id,organization_id,escalation_policy_id,name) VALUES($1,$2,$3,$4)", service, f.orgs[side], policy, "Signed Service "+name)
			exec("INSERT INTO integration_keys(id,service_id,name,type) VALUES($1,$2,$3,'generic')", key, service, "Signed Key "+name)
			exec("INSERT INTO alerts(id,service_id,status,summary) VALUES($1,$2,'closed',$3)", f.alerts[name], service, "Signed Alert "+name)
			for j := 0; j < 2; j++ {
				var eventID int
				err := h.App().DB().QueryRowContext(ctx, "INSERT INTO alert_logs(alert_id,event,message) VALUES($1,'created',$2) RETURNING id",
					f.alerts[name], fmt.Sprintf("Signed Event %s %d", name, j)).Scan(&eventID)
				require.NoError(t, err)
				f.events[name] = append(f.events[name], eventID)
			}
			msg := h.UUID("signed-message-" + name)
			f.messages[name] = msg
			at := time.Date(2026, time.January, 2, 0, int(name[0]-'a')*5+i, 0, 0, time.UTC)
			exec("INSERT INTO outgoing_messages(id,message_type,created_at,sent_at,last_status,contact_method_id,user_id,service_id,alert_id,escalation_policy_id) VALUES($1,'alert_notification',$2,$2,'delivered',$3,$4,$5,$6,$7)", msg, at, h.UUID("signed-cm-"+side), h.UUID("signed-user-"+side+"1"), service, f.alerts[name], policy)
		}
	}
	t.Logf("database fixture ownership users/services=%v alerts=%v messages=%v", f.owners, f.alerts, f.messages)
	return f
}

func (f *signedReadFixture) state(t *testing.T) map[string]string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	out := make(map[string]string)
	for _, table := range []string{"users", "user_organization_assignments", "user_contact_methods", "user_notification_rules", "services", "integration_keys", "alerts", "alert_logs", "outgoing_messages", "service_update_audit_events", "notification_channels", "message_status_history"} {
		var state string
		q := "SELECT count(*)::text || ':' || md5(coalesce(string_agg(to_jsonb(x)::text, '' ORDER BY to_jsonb(x)::text),'')) FROM " + table + " x"
		require.NoError(t, f.h.App().DB().QueryRowContext(ctx, q).Scan(&state))
		out[table] = state
	}
	return out
}

type signedReadResponse struct {
	Data   map[string]json.RawMessage
	Errors []struct {
		Path       harness.QLPath
		Message    string
		Extensions struct{ Code string }
	}
}

func (f *signedReadFixture) request(t *testing.T, label, actor, q string, vars map[string]any) *signedReadResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	body, err := json.Marshal(map[string]any{"query": q, "variables": vars})
	require.NoError(t, err)
	before := f.state(t)
	var role, orgRole, home string
	actorID := f.h.UUID("signed-user-" + actor)
	err = f.h.App().DB().QueryRowContext(ctx, "SELECT u.role::text,a.organization_role::text,a.effective_organization_id FROM users u JOIN user_organization_assignments a ON a.user_id=u.id WHERE u.id=$1", actorID).Scan(&role, &orgRole, &home)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.h.URL()+"/api/graphql", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: f.tokens[actor]})
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	require.NoError(t, err)
	var got signedReadResponse
	require.NoError(t, json.Unmarshal(raw, &got))
	safeVars := make(map[string]any, len(vars))
	for k, v := range vars {
		opts, ok := v.(map[string]any)
		if !ok {
			safeVars[k] = v
			continue
		}
		safe := make(map[string]any, len(opts))
		for key, value := range opts {
			if key == "after" {
				safe[key] = "[omitted]"
				continue
			}
			if text, ok := value.(string); ok {
				for _, secret := range f.secrets {
					text = strings.ReplaceAll(text, secret, "[omitted]")
				}
				value = text
			}
			safe[key] = value
		}
		safeVars[k] = safe
	}
	for _, k := range []string{"cursor", "key"} {
		if _, exists := safeVars[k]; exists {
			safeVars[k] = "[omitted]"
		}
	}
	safeErrors := make([]map[string]any, 0, len(got.Errors))
	for _, gqlErr := range got.Errors {
		safe := map[string]any{"Path": gqlErr.Path, "Extensions": gqlErr.Extensions}
		if strings.Contains(gqlErr.Message, "invalid MessageLog cursor; restart from the first page") {
			safe["Message"] = "invalid MessageLog cursor; restart from the first page"
		}
		safeErrors = append(safeErrors, safe)
	}
	logged, err := json.Marshal(map[string]any{
		"method": http.MethodPost, "path": "/api/graphql", "status": resp.StatusCode,
		"actor": actorID, "role": role, "orgRole": orgRole, "home": home,
		"query": q, "variables": safeVars, "data": signedReadRedact(got.Data, f.secrets), "errors": safeErrors,
	})
	require.NoError(t, err)
	t.Logf("%s %s", label, logged)
	after := f.state(t)
	require.Equal(t, before, after, "business table counts and digests after %s", label)
	t.Logf("%s business rows before=%v after=%v", label, before, after)
	return &got
}

func signedReadRedact(data map[string]json.RawMessage, secrets []string) map[string]any {
	out := make(map[string]any, len(data))
	var clean func(any) any
	clean = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for key, value := range x {
				if key == "endCursor" || key == "href" {
					if value != nil {
						x[key] = "[omitted]"
					}
					continue
				}
				x[key] = clean(value)
			}
		case []any:
			for i, val := range x {
				x[i] = clean(val)
			}
		case string:
			for _, s := range secrets {
				x = strings.ReplaceAll(x, s, "[omitted]")
			}
			return x
		}
		return v
	}
	for key, raw := range data {
		var value any
		if json.Unmarshal(raw, &value) == nil {
			out[key] = clean(value)
		}
	}
	return out
}

type signedReadPage struct {
	Nodes []struct {
		ID           string
		Name         string
		AlertID      int
		ServiceID    string
		Organization struct{ ID string }
		Service      *struct {
			ID           string
			Organization struct{ ID string }
		}
		Message string
	}
	PageInfo struct {
		HasNextPage bool
		EndCursor   string
	}
}

func signedReadDecodePage(t *testing.T, v *signedReadResponse, field string) signedReadPage {
	t.Helper()
	require.Empty(t, v.Errors, field)
	var page signedReadPage
	require.NoError(t, json.Unmarshal(v.Data[field], &page))
	return page
}

func (f *signedReadFixture) profile(t *testing.T) {
	t.Helper()
	view := "{id name contactMethods{" + c9CMFields + "} notificationRules{id contactMethodID contactMethod{" + c9CMFields + "}}}"
	q := "query($home:ID!,$foreign:ID!){self:user{id name} home:user(id:$home)" + view + " foreign:user(id:$foreign)" + view + " again:user(id:$home){id name}}"
	for _, actor := range []string{"a1", "member-a", "admin-a", "pa-a", "member-b"} {
		home, foreign := "a1", "b1"
		if actor == "member-b" {
			home, foreign = foreign, home
		}
		hid, fid := f.h.UUID("signed-user-"+home), f.h.UUID("signed-user-"+foreign)
		res := f.request(t, "Profile alias batch", actor, q, map[string]any{"home": hid, "foreign": fid})
		require.Contains(t, string(res.Data["self"]), f.h.UUID("signed-user-"+actor))
		require.Contains(t, string(res.Data["home"]), hid)
		require.Contains(t, string(res.Data["again"]), hid)
		if actor != "pa-a" {
			require.Equal(t, "null", string(res.Data["foreign"]), "ordinary Human foreign profile")
		} else {
			pa := f.request(t, "PlatformAdmin foreign profile", actor, "query($foreign:ID!){user(id:$foreign){id name}}", map[string]any{"foreign": fid})
			require.Empty(t, pa.Errors)
			require.Contains(t, string(pa.Data["user"]), fid)
		}
		for _, side := range []string{"a", "b"} {
			destination := "signed-read-private-" + side + "@example.invalid"
			if actor == "a1" && side == "a" {
				require.True(t, strings.Contains(string(res.Data["home"]), destination), "owner sees private synthetic destination")
			} else {
				require.False(t, strings.Contains(string(res.Data["home"]), destination), "private destination visible to non-owner")
			}
			require.False(t, strings.Contains(string(res.Data["foreign"]), destination), "private destination visible through foreign profile")
		}
	}
}

func (f *signedReadFixture) servicesAndKeys(t *testing.T) {
	t.Helper()
	const svcQuery = "query($svc:ID!){service(id:$svc){id name organization{id} integrationKeys{name serviceID type}}}"
	const keyQuery = "query($key:ID!){integrationKey(id:$key){name serviceID type}}"
	for _, actor := range []string{"member-a", "admin-a", "pa-a", "admin-b"} {
		for _, side := range []string{"a", "b"} {
			n := side + "1"
			svc := f.h.UUID("signed-service-" + n)
			targetHome := side == "a" && actor != "admin-b" || side == "b" && actor == "admin-b"
			allowedSvc := targetHome || actor == "pa-a"
			allowedKey := allowedSvc && actor != "member-a"
			service := f.request(t, "Service known ID", actor, "query($svc:ID!){service(id:$svc){id name organization{id}}}", map[string]any{"svc": svc})
			if allowedSvc {
				require.Empty(t, service.Errors)
				require.Contains(t, string(service.Data["service"]), f.orgs[side])
				require.Contains(t, string(service.Data["service"]), svc)
			} else {
				require.Equal(t, "null", string(service.Data["service"]))
			}
			nested := f.request(t, "Service to IntegrationKeys", actor, svcQuery, map[string]any{"svc": svc})
			if allowedKey {
				require.Empty(t, nested.Errors)
				require.Contains(t, string(nested.Data["service"]), f.orgs[side])
				require.Contains(t, string(nested.Data["service"]), "Signed Key "+n)
			} else {
				require.False(t, bytes.Contains(nested.Data["service"], []byte("Signed Key "+n)), "nested IntegrationKey escaped management guard")
				if !allowedSvc {
					require.Equal(t, "null", string(nested.Data["service"]))
				}
			}
			direct := f.request(t, "IntegrationKey known ID", actor, keyQuery, map[string]any{"key": ikManagementID(t, f.h, f.h.UUID("signed-key-"+n))})
			if allowedKey {
				require.Empty(t, direct.Errors)
				require.Contains(t, string(direct.Data["integrationKey"]), svc)
			} else {
				require.False(t, bytes.Contains(direct.Data["integrationKey"], []byte("Signed Key "+n)))
				require.NotEmpty(t, direct.Errors)
			}
		}
	}
}

func (f *signedReadFixture) connections(t *testing.T) {
	t.Helper()
	const info = "pageInfo{hasNextPage endCursor}"
	type entry struct{ field, doc, a, b string }
	for _, e := range []entry{
		{"users", "query($opts:UserSearchOptions){users(input:$opts){nodes{id name} " + info + "}}", "member-a", "member-b"},
		{"services", "query($opts:ServiceSearchOptions){services(input:$opts){nodes{id name organization{id}} " + info + "}}", "admin-a", "admin-b"},
		{"integrationKeys", "query($opts:IntegrationKeySearchOptions){integrationKeys(input:$opts){nodes{name type serviceID} " + info + "}}", "admin-a", "admin-b"},
		{"alerts", "query($opts:AlertSearchOptions){alerts(input:$opts){nodes{id alertID serviceID service{id organization{id}}} " + info + "}}", "member-a", "member-b"},
	} {
		filter := map[string]string{"users": "Signed Person", "services": "Signed Service", "integrationKeys": "", "alerts": "Signed Alert"}[e.field]
		load := func(label, actor, cursor, target string, limit int) signedReadPage {
			t.Helper()
			opts := map[string]any{"first": limit, "search": filter}
			if cursor != "" {
				opts["after"] = cursor
				// The HTTP document carries a real cursor. The log records its source label.
			}
			if target != "" {
				switch e.field {
				case "users", "services":
					opts["targetOrganizationID"] = f.orgs[target]
				case "alerts":
					opts["filterByServiceID"] = []string{f.h.UUID("signed-service-" + target + "1")}
				case "integrationKeys":
					opts["search"] = ikManagementID(t, f.h, f.h.UUID("signed-key-"+target+"1"))
				}
			}
			// Hide cursor from diagnostic output without changing the query payload.
			res := f.request(t, label+" "+e.field, actor, e.doc, map[string]any{"opts": opts})
			if e.field == "alerts" && cursor != "" && target != "" {
				require.Len(t, res.Errors, 1)
				require.Equal(t, "Alert search scope changed", res.Errors[0].Message)
				require.Empty(t, res.Data[e.field])
				return signedReadPage{}
			}
			if actor != "pa-a" && target != "" && (e.field == "users" || e.field == "services") {
				require.NotEmpty(t, res.Errors)
				require.Empty(t, res.Data[e.field])
				return signedReadPage{}
			}
			return signedReadDecodePage(t, res, e.field)
		}
		check := func(page signedReadPage, side string) {
			t.Helper()
			for _, n := range page.Nodes {
				id := n.ID
				if n.AlertID != 0 || e.field == "integrationKeys" {
					id = n.ServiceID
				}
				require.Equal(t, f.orgs[side], f.owners[id], "returned object database ownership")
				if n.Organization.ID != "" {
					require.Equal(t, f.orgs[side], n.Organization.ID)
				}
				if n.Service != nil {
					require.Equal(t, id, n.Service.ID)
					require.Equal(t, f.orgs[side], n.Service.Organization.ID)
				}
			}
		}
		a := load("A page one", e.a, "", "", 1)
		b := load("B page one", e.b, "", "", 1)
		for _, p := range []signedReadPage{a, b} {
			require.Len(t, p.Nodes, 1)
			require.True(t, p.PageInfo.HasNextPage)
			require.NotEmpty(t, p.PageInfo.EndCursor)
		}
		check(a, "a")
		check(b, "b")
		a2 := load("A page two", e.a, a.PageInfo.EndCursor, "", 1)
		b2 := load("B page two", e.b, b.PageInfo.EndCursor, "", 1)
		check(a2, "a")
		check(b2, "b")
		allA := load("A unpaged witness", e.a, "", "", 10)
		allB := load("B unpaged witness", e.b, "", "", 10)
		require.Len(t, allA.Nodes, 2)
		require.Len(t, allB.Nodes, 2)
		require.Equal(t, allA.Nodes, append(a.Nodes, a2.Nodes...), "A cursor sequence")
		require.Equal(t, allB.Nodes, append(b.Nodes, b2.Nodes...), "B cursor sequence")
		check(load("A replays B cursor, changing filter and size", e.a, b.PageInfo.EndCursor, "b", 3), "a")
		check(load("B replays A cursor, changing filter and size", e.b, a.PageInfo.EndCursor, "a", 3), "b")
		switch e.field {
		case "services":
			home := load("PlatformAdmin Service List defaults to Home", "pa-a", "", "", 10)
			require.Equal(t, allA.Nodes, home.Nodes)
			foreign := load("PlatformAdmin approved targeted Service List", "pa-a", "", "b", 10)
			require.Equal(t, allB.Nodes, foreign.Nodes)
		case "integrationKeys":
			searchHome := load("IntegrationKey lookup by credential prefix", e.a, "", "a", 5)
			require.Len(t, searchHome.Nodes, 1)
			check(searchHome, "a")
			searchForeign := load("IntegrationKey search for known Foreign ID", e.a, "", "b", 5)
			require.Empty(t, searchForeign.Nodes)
			global := load("PlatformAdmin approved Global List", "pa-a", "", "", 10)
			require.ElementsMatch(t, append(allA.Nodes, allB.Nodes...), global.Nodes)
			member := f.request(t, "Member IntegrationKey search denied", "member-a", e.doc,
				map[string]any{"opts": map[string]any{"first": 1}})
			require.NotEmpty(t, member.Errors)
		case "users":
			global := load("PlatformAdmin approved Global List", "pa-a", "", "", 10)
			require.Len(t, global.Nodes, 4)
			require.ElementsMatch(t, append(allA.Nodes, allB.Nodes...), global.Nodes)
		}
	}
}

func (f *signedReadFixture) alertsAndEvents(t *testing.T) {
	t.Helper()
	const one = "query($home:Int!,$foreign:Int!){home:alert(id:$home){alertID summary service{id organization{id}} recentEvents(input:{limit:1}){nodes{id alertID message} pageInfo{hasNextPage endCursor}}} foreign:alert(id:$foreign){alertID service{id organization{id}} recentEvents{nodes{id alertID}}}}"
	type eventPage struct {
		Nodes []struct {
			ID, AlertID int
			Message     string
		}
		PageInfo struct {
			EndCursor   string
			HasNextPage bool
		}
	}
	eventFirst := make(map[string]eventPage)
	for _, actor := range []string{"member-a", "admin-a", "pa-a", "member-b"} {
		home, foreign, side := "a1", "b1", "a"
		if actor == "member-b" {
			home, foreign, side = foreign, home, "b"
		}
		res := f.request(t, "Alert Loader batch and current event relation", actor, one, map[string]any{"home": f.alerts[home], "foreign": f.alerts[foreign]})
		type alertNode struct {
			AlertID int
			Service struct {
				ID           string
				Organization struct{ ID string }
			}
			RecentEvents eventPage
		}
		var node alertNode
		require.Empty(t, res.Errors)
		require.NoError(t, json.Unmarshal(res.Data["home"], &node))
		require.Equal(t, f.alerts[home], node.AlertID)
		require.Equal(t, f.h.UUID("signed-service-"+home), node.Service.ID)
		require.Equal(t, f.orgs[side], node.Service.Organization.ID)
		require.Len(t, node.RecentEvents.Nodes, 1)
		require.Equal(t, f.alerts[home], node.RecentEvents.Nodes[0].AlertID)
		require.Equal(t, f.events[home][1], node.RecentEvents.Nodes[0].ID)
		require.Equal(t, "Created", node.RecentEvents.Nodes[0].Message)
		require.True(t, node.RecentEvents.PageInfo.HasNextPage)
		require.NotEmpty(t, node.RecentEvents.PageInfo.EndCursor)
		eventFirst[side] = node.RecentEvents
		if actor == "pa-a" {
			var foreignNode alertNode
			require.NoError(t, json.Unmarshal(res.Data["foreign"], &foreignNode))
			require.Equal(t, f.alerts[foreign], foreignNode.AlertID)
			require.Equal(t, f.h.UUID("signed-service-"+foreign), foreignNode.Service.ID)
			require.Equal(t, f.orgs["b"], foreignNode.Service.Organization.ID)
			require.Len(t, foreignNode.RecentEvents.Nodes, len(f.events[foreign]))
			for _, event := range foreignNode.RecentEvents.Nodes {
				require.Equal(t, f.alerts[foreign], event.AlertID)
			}
			continue
		}
		require.Equal(t, "null", string(res.Data["foreign"]))
	}
	const nextEvent = "query($home:Int!,$cursor:String!){alert(id:$home){recentEvents(input:{after:$cursor,limit:1}){nodes{id alertID message} pageInfo{hasNextPage endCursor}}}}"
	for _, side := range []string{"a", "b"} {
		home := side + "1"
		page := f.request(t, "Alert recentEvents next page", "member-"+side, nextEvent,
			map[string]any{"home": f.alerts[home], "cursor": eventFirst[side].PageInfo.EndCursor})
		var got struct{ RecentEvents eventPage }
		require.Empty(t, page.Errors)
		require.NoError(t, json.Unmarshal(page.Data["alert"], &got))
		require.Len(t, got.RecentEvents.Nodes, 1)
		require.Equal(t, f.events[home][0], got.RecentEvents.Nodes[0].ID)
		require.Equal(t, f.alerts[home], got.RecentEvents.Nodes[0].AlertID)
	}
	for _, scope := range []struct{ home, foreign string }{{"a", "b"}, {"b", "a"}} {
		page := f.request(t, "Alert recentEvents cross-Organization cursor replay", "member-"+scope.home, nextEvent,
			map[string]any{"home": f.alerts[scope.home+"1"], "cursor": eventFirst[scope.foreign].PageInfo.EndCursor})
		var got struct{ RecentEvents eventPage }
		if len(page.Errors) == 0 {
			require.NoError(t, json.Unmarshal(page.Data["alert"], &got))
			for _, event := range got.RecentEvents.Nodes {
				require.Equal(t, f.alerts[scope.home+"1"], event.AlertID)
			}
		}
	}
}

func TestSignedHumanReadOrganization(t *testing.T) {
	f := newSignedReadFixture(t)
	f.profile(t)
	f.servicesAndKeys(t)
	f.connections(t)
	f.alertsAndEvents(t)
	f.messageLogs(t)
}
