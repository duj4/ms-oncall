package smoke

import (
	"fmt"
	"github.com/stretchr/testify/require"
	"testing"

	"github.com/target/goalert/test/smoke/harness"
)

// TestWebhookChannelAddToEPStep tests that webhook channels can be added to an EPStep.
func TestWebhookChannelAddToEPStep(t *testing.T) {
	t.Parallel()
	baseURL, messages := recordedWebhookChannels(t, "/test")

	sql := `
	insert into escalation_policies (id, name, organization_id)
	values
		({{uuid "eid"}}, 'esc policy', {{smokeOrganizationID}});
	
	insert into services (id, escalation_policy_id, name, organization_id)
	values
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});
`
	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	doQL := func(t *testing.T, query string) {
		g := h.GraphQLQuery2(query)
		for _, err := range g.Errors {
			t.Error("GraphQL Error:", err.Message)
		}
		if len(g.Errors) > 0 {
			t.Fatal("errors returned from GraphQL")
		}

		t.Log("Response:", string(g.Data))
	}

	doQL(t, fmt.Sprintf(`
		mutation { 
			createEscalationPolicyStep(input:{
				escalationPolicyID: "%s",
				delayMinutes: 5,
				targets: [{
					id: "%s", 
					type: chanWebhook,
				}],
			}){
				id
			}
		}
	`, h.UUID("eid"), baseURL+"/test"))

	h.CreateAlert(h.UUID("sid"), "testing")
	require.Equal(t, "testing", takeWebhookChannelMessage(t, messages["/test"]).Summary)
}
