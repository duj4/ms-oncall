package smoke

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/engine/signalmgr"
	"github.com/target/goalert/expflag"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/test/smoke/harness"
)

// Queueing and scheduling are generic Signal contracts. The Engine's message
// dispatcher stays paused: ordinary queued Webhook Signal delivery is unsupported.
func TestSupportedSignalAdmissionAndQueue(t *testing.T) {
	r := newSupportedWebhookReceiver(t)
	fixture := stepParentOrganizationSQL + `
		INSERT INTO services(id,name,escalation_policy_id,organization_id) VALUES
			({{uuid "svc-a"}},'Signal local',{{uuid "policy-a"}},{{smokeOrganizationID}}),
			({{uuid "svc-other"}},'Signal foreign',{{uuid "policy-b"}},{{uuid "org-b"}});
	`
	h := harness.NewHarnessWithFlags(t, fixture, "", expflag.FlagSet{expflag.Signals})
	defer h.Close()
	pauseStepOrganizationEngine(t, h)
	h.GraphQLToken(harness.DefaultGraphQLAdminUserID)
	snapshot := func() string {
		t.Helper()
		var state string
		require.NoError(t, h.App().DB().QueryRow(`SELECT jsonb_build_object(
			'channels',(SELECT coalesce(jsonb_agg(to_jsonb(c)||jsonb_build_object('row_version',c.xmin::text) ORDER BY c.id),'[]') FROM notification_channels c),
			'signals',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]') FROM pending_signals s),
			'jobs',(SELECT coalesce(jsonb_agg(to_jsonb(j) ORDER BY j.id),'[]') FROM river_job j WHERE queue='engine-signal-mgr'),
			'outgoing',(SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY o.id),'[]') FROM outgoing_messages o))::text`).Scan(&state))
		return state
	}
	query := func(service, dest string) *harness.QLResponse {
		return h.GraphQLQuery2(fmt.Sprintf(`mutation{sendSignal(input:{serviceID:%q,dest:{type:"builtin-webhook",args:{webhook_url:%q}},params:{body:"queued body",content_type:"text/plain"}})}`, service, dest))
	}
	for _, service := range []string{h.UUID("svc-other"), h.UUID("missing-service")} {
		before := snapshot()
		verifyError := h.ExpectBackendError("sendSignal sql: no rows in result set")
		require.NotEmpty(t, query(service, r.URL+"/queued").Errors)
		verifyError()
		require.Equal(t, before, snapshot(), "foreign/missing Service must cause exact zero state change")
	}
	before := snapshot()
	require.NotEmpty(t, query(h.UUID("svc-a"), "relative-url").Errors)
	require.Equal(t, before, snapshot(), "invalid destination must not create a channel or signal")
	ctx := permission.UserSourceContext(t.Context(), harness.DefaultGraphQLAdminUserID, permission.RoleAdmin,
		&permission.SourceInfo{Type: permission.SourceTypeAuthProvider, ID: uuid.NewString()})
	app := graphqlapp.App{DB: h.App().DB(), ServiceStore: h.App().ServiceStore, NCStore: h.App().NCStore}
	ok, err := app.Mutation().SendSignal(expflag.Context(ctx, expflag.FlagSet{expflag.Signals}), graphql2.SendSignalInput{
		ServiceID: h.UUID("svc-a"), Dest: &gadb.DestV1{Type: "builtin-webhook", Args: map[string]string{"webhook_url": r.URL + "/queued"}},
	})
	require.False(t, ok)
	require.True(t, permission.IsPermissionError(err))
	require.Equal(t, before, snapshot(), "User role without finite human authority is insufficient")
	for range 2 {
		response := query(h.UUID("svc-a"), r.URL+"/queued")
		require.Empty(t, response.Errors)
		require.JSONEq(t, `{"sendSignal":true}`, string(response.Data))
	}
	var signals, channels int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*),count(DISTINCT dest_id) FROM pending_signals WHERE service_id=$1 AND message_id IS NULL`, h.UUID("svc-a")).Scan(&signals, &channels))
	require.Equal(t, 2, signals)
	require.Equal(t, 1, channels, "same destination maps to one channel")
	var params string
	require.NoError(t, h.App().DB().QueryRow(`SELECT params::text FROM pending_signals WHERE service_id=$1 LIMIT 1`, h.UUID("svc-a")).Scan(&params))
	require.JSONEq(t, `{"body":"queued body","content_type":"text/plain"}`, params)

	// Run the existing SignalManager River worker without running the Engine
	// message dispatcher. No mock provider or new delivery capability is involved.
	require.NoError(t, h.App().River.Start(t.Context()))
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require.NoError(t, h.App().River.Stop(ctx))
	}()
	for range 2 {
		job, err := h.App().River.Insert(t.Context(), signalmgr.SchedMsgsArgs{ServiceID: uuid.NullUUID{UUID: uuid.MustParse(h.UUID("svc-a")), Valid: true}}, &river.InsertOpts{Queue: signalmgr.QueueName})
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			var completed bool
			err := h.App().DB().QueryRow(`SELECT state='completed' FROM river_job WHERE id=$1`, job.Job.ID).Scan(&completed)
			return err == nil && completed
		}, 10*time.Second, 10*time.Millisecond)
	}
	var outgoing, scheduled, unscheduled int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM outgoing_messages WHERE service_id=$1 AND message_type='signal_message' AND last_status='pending'`, h.UUID("svc-a")).Scan(&outgoing))
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FILTER(WHERE message_id IS NOT NULL),count(*) FILTER(WHERE message_id IS NULL) FROM pending_signals WHERE service_id=$1`, h.UUID("svc-a")).Scan(&scheduled, &unscheduled))
	require.Equal(t, 1, outgoing, "only one pending outgoing Signal per Service/destination")
	require.Equal(t, 1, scheduled)
	require.Equal(t, 1, unscheduled)
	require.Empty(t, r.events(""), "queue evidence is not Webhook delivery evidence")
}
