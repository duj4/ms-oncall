package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/permission"
)

func TestUniversalIntegrationKeyRetired(t *testing.T) {
	h := integrationKeyOrganizationHarness(t)
	ikSetAuthority(t, h, "ORG_ADMIN", false)
	before := integrationKeyOrganizationSnapshot(t, h)
	introspection := stepOrganizationQuery(t, h, `{
		integrationKeyTypes { id }
		destinations: destinationTypes { type }
		keyType: __type(name:"IntegrationKeyType") { enumValues { name } }
		key: __type(name:"IntegrationKey") { fields { name } }
		mutation: __type(name:"Mutation") { fields { name } }
		query: __type(name:"Query") { fields { name } }
		config: __type(name:"KeyConfig") { name }
		rule: __type(name:"KeyRule") { name }
		token: __type(name:"TokenInfo") { name }
	}`)
	require.Empty(t, introspection.Errors)
	body := string(introspection.Data)
	require.NotContains(t, body, `"sendSignal"`)
	for _, name := range []string{"universal", "generateKeyToken", "promoteSecondaryToken", "deleteSecondaryToken", "updateKeyConfig", "actionInputValidate", "tokenInfo", "builtin-alert"} {
		require.NotContains(t, body, fmt.Sprintf("%q", name))
	}
	for _, name := range []string{"config", "rule", "token"} {
		require.Contains(t, body, fmt.Sprintf("%q:null", name))
	}
	for _, query := range []string{
		fmt.Sprintf(`mutation{createIntegrationKey(input:{serviceID:%q,name:"Retired",type:universal}){id}}`, h.UUID("service-a")),
		fmt.Sprintf(`mutation{createService(input:{name:"Retired",escalationPolicyID:%q,newIntegrationKeys:[{name:"Retired",type:universal}]}){id}}`, h.UUID("policy-a")),
		fmt.Sprintf(`mutation{generateKeyToken(id:%q)}`, h.UUID("generic-a")),
		fmt.Sprintf(`{ integrationKey(id:%q){ config { rules { id } } tokenInfo { primaryHint } } }`, h.UUID("generic-a")),
	} {
		payload, err := json.Marshal(map[string]string{"query": query})
		require.NoError(t, err)
		lifecycleHTTP(t.Context(), h.URL(), http.MethodPost, "/api/graphql", h.GraphQLToken(h.UUID("user-a")),
			string(payload), true).requireCode(t, http.StatusUnprocessableEntity)
	}
	store := h.App().IntegrationKeyStore
	ctx := permission.SystemContext(context.Background(), "UIKRetired")
	key, err := store.Create(ctx, h.App().DB(), &integrationkey.IntegrationKey{
		Name: "Retired", ServiceID: h.UUID("service-a"), Type: integrationkey.Type("universal"),
	}, nil)
	require.Error(t, err)
	require.Nil(t, key)
	require.Equal(t, before, integrationKeyOrganizationSnapshot(t, h))
}

func TestUniversalIntegrationKeyRetiredBrowser(t *testing.T) {
	h := integrationKeyOrganizationHarness(t)
	ikSetAuthority(t, h, "ORG_ADMIN", false)
	require.NotEmpty(t, os.Getenv("UIK_CHROMIUM_EXECUTABLE"))
	input, err := json.Marshal(map[string]string{
		"url": h.URL(), "cookieName": auth.CookieName, "session": h.GraphQLToken(h.UUID("user-a")),
		"serviceID": h.UUID("service-a"), "keyID": h.UUID("generic-a"),
	})
	require.NoError(t, err)
	browser := exec.CommandContext(t.Context(), "node", "testdata/universal-integration-key-retired-browser.cjs")
	browser.Stdin = bytes.NewReader(input)
	output, err := browser.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
}
