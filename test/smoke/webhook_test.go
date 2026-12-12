package smoke

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

type WebhookTestingAlert struct {
	AlertID     int
	Type        string
	Summary     string
	Details     string
	ServiceID   string
	ServiceName string
}

func TestWebhookAlert(t *testing.T) {
	t.Parallel()

	ch := make(chan WebhookTestingAlert, 1)

	harness.RequireDatabase(t)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var alert WebhookTestingAlert
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&alert) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case ch <- alert:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusConflict)
		}
	}))

	defer ts.Close()

	sql := `
	insert into users (id, name, email, role)
	values 
		({{uuid "user"}}, 'bob', 'joe', 'user');
	insert into user_contact_methods (id, user_id, name, type, value, pending)
	values
		({{uuid "cm1"}}, {{uuid "user"}}, 'personal', 'WEBHOOK', '` + ts.URL + `', false);

	insert into user_notification_rules (user_id, contact_method_id, delay_minutes) 
	values
		({{uuid "user"}}, {{uuid "cm1"}}, 0);

	insert into escalation_policies (id, name, organization_id)
	values
		({{uuid "eid"}}, 'esc policy', {{smokeOrganizationID}});
	insert into escalation_policy_steps (id, escalation_policy_id) 
	values
		({{uuid "esid"}}, {{uuid "eid"}});
	insert into escalation_policy_actions (escalation_policy_step_id, user_id) 
	values 
		({{uuid "esid"}}, {{uuid "user"}});

	insert into services (id, escalation_policy_id, name, description, organization_id)
	values
		({{uuid "sid"}}, {{uuid "eid"}}, 'service', 'testing', {{smokeOrganizationID}});

	insert into alerts (id, service_id, summary, details, status, dedup_key)
	values
		(198, {{uuid "sid"}}, 'testing summary', 'testing details', 'triggered', 'auto:1:foo');
`

	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	select {
	case alert := <-ch:
		require.Equal(t, WebhookTestingAlert{
			AlertID: 198, Type: "Alert", Summary: "testing summary", Details: "testing details",
			ServiceID: h.UUID("sid"), ServiceName: "service",
		}, alert)
	case <-time.After(15 * time.Second):
		t.Fatal("Core did not deliver the Alert webhook")
	}
	require.Eventually(t, func() bool {
		var sent bool
		err := h.App().DB().QueryRow(`SELECT EXISTS (SELECT FROM outgoing_messages
			WHERE alert_id=198 AND contact_method_id=$1 AND message_type='alert_notification'
			  AND last_status IN ('sent','delivered'))`, h.UUID("cm1")).Scan(&sent)
		return err == nil && sent
	}, 5*time.Second, 20*time.Millisecond)
}
