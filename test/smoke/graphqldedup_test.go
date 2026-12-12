package smoke

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/target/goalert/test/smoke/harness"
)

// TestGraphQLDedup verifies creation with a dedup key and explicit-ID close.
func TestGraphQLDedup(t *testing.T) {
	t.Parallel()

	sql := `
	insert into users (id, name, email, role)
	values 
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value, pending)
	values
		({{uuid "cm"}}, {{uuid "user"}}, 'personal', 'SMS', {{phone "1"}}, false);

	insert into user_notification_rules (user_id, contact_method_id, delay_minutes) 
	values
		({{uuid "user"}}, {{uuid "cm"}}, 0);

	insert into escalation_policies (id, name, repeat, organization_id)
	values
		({{uuid "eid"}}, 'esc policy', 5, {{smokeOrganizationID}});
	insert into escalation_policy_steps (id, escalation_policy_id, delay) 
	values
		({{uuid "esid"}}, {{uuid "eid"}}, 10);
	insert into escalation_policy_actions (escalation_policy_step_id, user_id) 
	values 
		({{uuid "esid"}}, {{uuid "user"}});

	insert into services (id, escalation_policy_id, name, organization_id)
	values
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', {{smokeOrganizationID}});
`

	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	doQL := func(query string) string {
		t.Helper()
		g := h.GraphQLQuery2(query)
		for _, err := range g.Errors {
			t.Error("GraphQL Error:", err.Message)
		}
		if len(g.Errors) > 0 {
			t.Fatal("errors returned from GraphQL")
		}
		t.Log("Response:", string(g.Data))
		return string(g.Data)
	}

	create := fmt.Sprintf(`mutation{createAlert(input: {summary: "Deduplicated alert", serviceID: "%s", dedup: "somekey1"}){id}}`, h.UUID("sid"))
	require.JSONEq(t, `{"createAlert":{"id":"1"}}`, doQL(create))
	duplicate := h.GraphQLQuery2(create)
	require.Len(t, duplicate.Errors, 1)
	require.Equal(t, "duplicate alert already exists", duplicate.Errors[0].Message)
	multiAckStatus(t, h, 1, "triggered")

	h.Twilio(t).Device(h.Phone("1")).ExpectSMS("Deduplicated alert")

	h.FastForward(10 * time.Minute)

	h.Twilio(t).Device(h.Phone("1")).ExpectSMS("Deduplicated alert")

	schema := h.GraphQLQuery2(`{__type(name:"Mutation"){fields{name}}}`)
	require.Empty(t, schema.Errors)
	require.NotContains(t, string(schema.Data), "closeMatchingAlert")
	multiAckStatus(t, h, 1, "triggered")
	doQL(`mutation{updateAlerts(input:{alertIDs:[1],newStatus:StatusClosed}){id}}`)
	multiAckStatus(t, h, 1, "closed")

	h.FastForward(10 * time.Minute)

	h.Twilio(t).WaitAndAssert()
}
