package smoke

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/user"
)

func TestUserDestinationAuthority(t *testing.T) {
	f := newPersonalFixture(t)
	h := f.h
	ownerKey := f.issue(t, "om", nil)
	platformKey := f.issue(t, "pd0", nil)
	type graphCaller func(*testing.T, string) personalResult
	human := func(actor string) graphCaller {
		return func(t *testing.T, query string) personalResult { return f.human(t, actor, query) }
	}
	key := func(bearer string) graphCaller {
		return func(t *testing.T, query string) personalResult { return f.gql(t, bearer, query) }
	}

	display := func(target string) string {
		return fmt.Sprintf(`query{target:destinationDisplayInfo(input:{type:"builtin-user",args:{user_id:%q}}){...Link}}
			fragment Link on DestinationDisplayInfo{text iconURL iconAltText linkURL}`, h.UUID(target))
	}
	name := func(target string) string {
		return fmt.Sprintf(`{target:destinationFieldValueName(input:{destType:"builtin-user",fieldID:"user_id",value:%q})}`, h.UUID(target))
	}
	validateField := func(target string) string {
		return fmt.Sprintf(`{target:destinationFieldValidate(input:{destType:"builtin-user",fieldID:"user_id",value:%q})}`, h.UUID(target))
	}
	search := func(target, organization string) string {
		var filter string
		if organization != "" {
			filter = fmt.Sprintf("targetOrganizationID:%q,", h.UUID(organization))
		}
		return fmt.Sprintf(`{target:destinationFieldSearch(input:{%sdestType:"builtin-user",fieldID:"user_id",search:%q}){nodes{label value}}}`, filter, "S2 SYNTHETIC "+target)
	}
	nested := func(policy string) string {
		return fmt.Sprintf(`query{policy:escalationPolicy(id:%q){steps{actions{displayInfo{...Link}}
			targets{name}}}} fragment Link on DestinationDisplayInfo{text iconURL linkURL}`, h.UUID(policy))
	}

	for _, test := range []struct {
		label, target, policy string
		call                  graphCaller
	}{
		{"member-home", "aowner", "ep-a", human("om")},
		{"org-admin-home", "aowner", "ep-a", human("oa")},
		{"personal-key-home", "aowner", "ep-a", key(ownerKey.Token)},
		{"normal-platform-foreign", "b", "ep-b", human("paa")},
		{"default-platform-foreign", "b", "ep-b", human("pd0")},
		{"default-platform-key-foreign", "b", "ep-b", key(platformKey.Token)},
	} {
		t.Run(test.label, func(t *testing.T) {
			d := test.call(t, display(test.target))
			d.requireOK(t, "target")
			require.Contains(t, string(d.data["target"]), "S2 SYNTHETIC "+test.target)
			require.Contains(t, string(d.data["target"]), "/api/v2/user-avatar/"+h.UUID(test.target))
			require.Contains(t, string(d.data["target"]), "/users/"+h.UUID(test.target))
			label := test.call(t, name(test.target))
			label.requireOK(t, "target")
			require.JSONEq(t, fmt.Sprintf("%q", "S2 SYNTHETIC "+test.target), string(label.data["target"]))
			valid := test.call(t, validateField(test.target))
			valid.requireOK(t, "target")
			require.Equal(t, "true", string(valid.data["target"]))
			options := test.call(t, search(test.target, ""))
			options.requireOK(t, "target")
			require.Contains(t, string(options.data["target"]), h.UUID(test.target))

			relation := test.call(t, nested(test.policy))
			relation.requireOK(t, "policy")
			require.Contains(t, string(relation.data["policy"]), "S2 SYNTHETIC "+test.target)
			require.Contains(t, string(relation.data["policy"]), "/api/v2/user-avatar/"+h.UUID(test.target))
		})
	}
	for _, test := range []struct {
		label string
		call  graphCaller
	}{
		{"member", human("om")}, {"org-admin", human("oa")}, {"personal-key", key(ownerKey.Token)},
	} {
		t.Run(test.label+"-isolated", func(t *testing.T) {
			for _, lookup := range []func(string) string{display, name} {
				foreign := test.call(t, lookup("b"))
				absent := test.call(t, lookup("absent"))
				foreign.requireDenied(t)
				absent.requireDenied(t)
				require.JSONEq(t, string(absent.raw), string(foreign.raw))
				require.NotContains(t, string(foreign.raw), h.UUID("b"))
				require.NotContains(t, string(foreign.raw), "S2 SYNTHETIC b")
			}
			for _, target := range []string{"b", "absent"} {
				r := test.call(t, validateField(target))
				r.requireOK(t, "target")
				require.Equal(t, "false", string(r.data["target"]))
			}
			r := test.call(t, search("b", ""))
			r.requireOK(t, "target")
			require.JSONEq(t, `{"nodes":[]}`, string(r.data["target"]))
			test.call(t, search("b", "s2-org-b")).requireDenied(t)
			r = test.call(t, nested("ep-b"))
			require.NotContains(t, string(r.raw), "S2 SYNTHETIC b")
			require.NotContains(t, string(r.raw), "/api/v2/user-avatar/"+h.UUID("b"))
		})
	}

	t.Run("canonical-users-and-independent-validation", func(t *testing.T) {
		id := h.UUID("aowner")
		upper := strings.ToUpper(id)
		require.NotEqual(t, id, upper)
		for _, lookup := range []func(string) string{display, name, validateField} {
			ordinary := f.human(t, "om", lookup("aowner"))
			normalized := f.human(t, "om", strings.ReplaceAll(lookup("aowner"), id, upper))
			ordinary.requireOK(t, "target")
			normalized.requireOK(t, "target")
			require.JSONEq(t, string(ordinary.data["target"]), string(normalized.data["target"]))
		}
		mixed := f.human(t, "om", fmt.Sprintf(`{
			profile:user(id:%q){id name}
			allowed:destinationFieldValueName(input:{destType:"builtin-user",fieldID:"user_id",value:%q})
			invalid:destinationFieldValidate(input:{destType:"builtin-user",fieldID:"user_id",value:"invalid"})
		}`, h.UUID("om"), upper))
		mixed.requireOK(t, "profile")
		mixed.requireOK(t, "allowed")
		require.Equal(t, `"S2 SYNTHETIC aowner"`, string(mixed.data["allowed"]))
		require.Equal(t, "false", string(mixed.data["invalid"]))
		invalidProfile := f.human(t, "om", fmt.Sprintf(`{
			profile:user(id:"invalid"){id name}
			allowed:destinationFieldValueName(input:{destType:"builtin-user",fieldID:"user_id",value:%q})
		}`, upper))
		require.Equal(t, http.StatusOK, invalidProfile.status)
		require.Equal(t, 1, invalidProfile.errors)
		require.Equal(t, "null", string(invalidProfile.data["profile"]))
		require.Equal(t, `"S2 SYNTHETIC aowner"`, string(invalidProfile.data["allowed"]))
		for _, actor := range []string{"paa", "pd0"} {
			r := f.human(t, actor, search("b", "s2-org-b"))
			r.requireOK(t, "target")
			require.Contains(t, string(r.data["target"]), h.UUID("b"))
			require.NotContains(t, string(r.data["target"]), h.UUID("aowner"))
		}
	})

	for _, req := range []string{display("aowner"), name("aowner"), validateField("aowner"), search("aowner", "")} {
		f.human(t, "od", req).requireDenied(t)
	}

	// A parent and action must satisfy their existing organization relationship.
	s2Exec(t, f.s2Fixture, "UPDATE escalation_policy_actions SET user_id=$1 WHERE id=$2", h.UUID("b"), h.UUID("action-step-a-1"))
	r := f.human(t, "om", nested("ep-a"))
	r.requireDenied(t)
	require.NotContains(t, string(r.raw), "S2 SYNTHETIC b")
	require.NotContains(t, string(r.raw), "/api/v2/user-avatar/"+h.UUID("b"))

	s2Exec(t, f.s2Fixture, "UPDATE users SET role='user' WHERE id=$1", h.UUID("pd0"))
	f.human(t, "pd0", display("b")).requireDenied(t)
	require.GreaterOrEqual(t, f.gql(t, platformKey.Token, display("b")).status, http.StatusBadRequest)

	// The generic store still supplies trusted internal User lookups; an
	// identity claim without current Human admission cannot do so in GraphQL.
	ctx := permission.SystemContext(t.Context(), "ContactProjectionTest")
	u, err := h.App().UserStore.FindOne(ctx, h.UUID("b"))
	require.NoError(t, err)
	require.Equal(t, h.UUID("b"), u.ID)
	q := (*graphqlapp.Query)(&graphqlapp.App{DB: h.App().DB(), UserStore: h.App().UserStore})
	input := graphql2.DestinationFieldValidateInput{DestType: user.DestTypeUser, FieldID: user.FieldUserID, Value: u.ID}
	value, err := q.DestinationFieldValueName(ctx, input)
	require.NoError(t, err)
	require.Equal(t, u.Name, value)
	unadmitted := permission.UserSourceContext(t.Context(), h.UUID("oa"), permission.RoleAdmin,
		&permission.SourceInfo{Type: permission.SourceTypeAuthProvider, ID: f.sessions["om"]})
	_, err = q.DestinationFieldValueName(unadmitted, input)
	require.True(t, permission.IsPermissionError(err))
}

func TestUserAvatarAuthority(t *testing.T) {
	f := newPersonalFixture(t)
	h := f.h
	const own = "https://avatar.example.invalid/owner.png"
	const home = "https://avatar.example.invalid/schedule-owner.png"
	const foreign = "https://avatar.example.invalid/foreign.png"
	for _, value := range []struct{ target, address string }{{"om", own}, {"aowner", home}, {"b", foreign}} {
		s2Exec(t, f.s2Fixture, "UPDATE users SET avatar_url=$1 WHERE id=$2", value.address, h.UUID(value.target))
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	type outcome struct {
		status   int
		location string
		body     string
	}
	read := func(t *testing.T, actor, target, prefix, bearer string) outcome {
		t.Helper()
		path := prefix + h.UUID(target)
		if prefix == "/v1/api/users/" {
			path += "/avatar"
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.URL()+path, nil)
		require.NoError(t, err)
		if actor != "" {
			req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: f.tokens[actor]})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer func() { require.NoError(t, res.Body.Close()) }()
		body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		require.NoError(t, err)
		require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
		return outcome{res.StatusCode, res.Header.Get("Location"), string(body)}
	}
	for _, path := range []string{"/api/v2/user-avatar/", "/v1/api/users/"} {
		for _, test := range []struct{ actor, target, address string }{
			{"om", "om", own}, {"om", "aowner", home}, {"oa", "aowner", home},
			{"paa", "b", foreign}, {"pd0", "b", foreign},
		} {
			result := read(t, test.actor, test.target, path, "")
			require.Equal(t, http.StatusFound, result.status)
			require.Equal(t, test.address, result.location)
		}
		for _, actor := range []string{"om", "oa", "od"} {
			result := read(t, actor, "b", path, "")
			require.Equal(t, http.StatusNotFound, result.status)
			require.Empty(t, result.location)
			require.Equal(t, read(t, actor, "absent", path, ""), result)
		}
	}
	r := f.human(t, "om", fmt.Sprintf(`{escalationPolicy(id:%q){steps{actions{displayInfo{...on DestinationDisplayInfo{iconURL}}}}}}`, h.UUID("ep-a")))
	r.requireOK(t, "escalationPolicy")
	require.Contains(t, string(r.raw), "/api/v2/user-avatar/"+h.UUID("aowner"))
	require.Equal(t, home, read(t, "om", "aowner", "/api/v2/user-avatar/", "").location)

	for _, credential := range []string{"", f.issue(t, "om", nil).Token} {
		r := read(t, "", "om", "/api/v2/user-avatar/", credential)
		require.Equal(t, http.StatusUnauthorized, r.status)
		require.Empty(t, r.location)
		require.NotContains(t, r.body, own)
	}
}
