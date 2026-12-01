package smoke

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/search"
)

const messageDiagnosticFields = "id alertID serviceID serviceName createdAt updatedAt sentAt type status retryCount destination source providerID"

const messageLogQuery = "query($opts:MessageLogSearchOptions){messageLogs(input:$opts){nodes{" +
	messageDiagnosticFields + "} pageInfo{hasNextPage endCursor}}}"
const debugMessageQuery = "{debugMessages{" + messageDiagnosticFields + "}}"
const messageStatsQuery = `query($opts:MessageLogSearchOptions,$origin:ISOTimestamp!){
	messageLogs(input:$opts){
		pageInfo{hasNextPage endCursor}
		stats{timeSeries(input:{bucketDuration:"PT1M",bucketOrigin:$origin}){start end count}}
	}
}`

func diagnosticIDs(nodes []graphql2.DebugMessage) []string {
	ids := make([]string, len(nodes))
	for i, node := range nodes {
		ids[i] = node.ID
	}
	return ids
}

func (f *signedReadFixture) messagePage(t *testing.T, actor string, filters map[string]any) (page graphql2.MessageLogConnection) {
	t.Helper()
	res := f.request(t, "MessageLog page", actor, messageLogQuery, map[string]any{"opts": filters})
	require.Empty(t, res.Errors)
	require.NoError(t, json.Unmarshal(res.Data["messageLogs"], &page))
	require.NotNil(t, page.PageInfo)
	f.requireDiagnosticPrivacy(t, res.Data["messageLogs"])
	return page
}

func (f *signedReadFixture) requireDiagnosticPrivacy(t *testing.T, data json.RawMessage) {
	t.Helper()
	for _, secret := range f.secrets {
		require.False(t, strings.Contains(string(data), secret), "diagnostics disclosed a protected fixture value")
	}
}

func (f *signedReadFixture) traverseMessagePages(t *testing.T, actor string, filters map[string]any, size int, want []string) {
	t.Helper()
	opts := maps.Clone(filters)
	opts["first"] = size
	seen := make([]string, 0, len(want))
	for {
		page := f.messagePage(t, actor, opts)
		wantCount := min(size, len(want)-len(seen))
		require.Len(t, page.Nodes, wantCount)
		seen = append(seen, diagnosticIDs(page.Nodes)...)
		require.Equal(t, len(seen) < len(want), page.PageInfo.HasNextPage)
		if !page.PageInfo.HasNextPage {
			require.Nil(t, page.PageInfo.EndCursor)
			break
		}
		require.NotNil(t, page.PageInfo.EndCursor)
		require.NotEmpty(t, *page.PageInfo.EndCursor)
		opts["after"] = *page.PageInfo.EndCursor
	}
	require.Equal(t, want, seen)
}

func (f *signedReadFixture) requireMessageDiagnosticDenial(t *testing.T, actor string, opts map[string]any, origin time.Time) {
	t.Helper()
	for _, op := range []struct{ root, query string }{
		{"messageLogs", messageLogQuery}, {"debugMessages", debugMessageQuery}, {"messageLogs", messageStatsQuery},
	} {
		got := f.request(t, "Message diagnostics denied", actor, op.query, map[string]any{"opts": opts, "origin": origin})
		require.NotEmpty(t, got.Errors)
		require.True(t, len(got.Data[op.root]) == 0 || string(got.Data[op.root]) == "null")
	}
}

func (f *signedReadFixture) addDefaultDiagnosticActor(t *testing.T, actor, role string) {
	t.Helper()
	id := f.h.UUID("signed-user-" + actor)
	db := f.h.App().DB()
	_, err := db.ExecContext(t.Context(), "INSERT INTO users(id,name,email,role) VALUES($1,$2,'',$3)", id, actor, role)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `INSERT INTO user_organization_assignments
		(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,
		 organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
		VALUES ($1,$2,'DEFAULT',NULL,'NONE','ZERO',now(),'signed-read-test',0)`, id, organization.DefaultOrganizationID)
	require.NoError(t, err)
	f.tokens[actor] = f.h.GraphQLToken(id)
}

func mixedMessageID(n int) string {
	return fmt.Sprintf("c0de0000-0000-4000-8000-%012d", n)
}

func (f *signedReadFixture) mixedMessages(t *testing.T, origin time.Time) {
	t.Helper()
	channel := f.h.UUID("signed-diagnostic-channel")
	channelSecret := "https://example.invalid/diagnostic-channel-secret"
	f.secrets = append(f.secrets, channelSecret)
	db := f.h.App().DB()
	_, err := db.ExecContext(t.Context(), `INSERT INTO notification_channels(id, name, type, value, dest)
		VALUES ($1,'Signed Diagnostic Channel','WEBHOOK',$2,jsonb_build_object('Type','builtin-webhook','Args',jsonb_build_object('webhook_url',$2::text)))`, channel, channelSecret)
	require.NoError(t, err)

	// Minutes are relative to origin. A negative minute stores a SQL NULL.
	for i, row := range []struct {
		status              string
		created, sent, last int
		service             string
	}{
		{"pending", 7, -1, -1, "a1"},
		{"pending", 8, -1, 3, "a1"},
		{"pending", 9, -1, 2, "b1"},
		{"failed", 8, -1, -1, "a1"},
		{"failed", 8, -1, -1, "a1"},
		{"sent", 6, 8, 1, "a1"},
		{"delivered", 5, 8, 10, "a1"},
		{"delivered", 5, 8, 3, "a1"},
		{"failed", 9, -1, 7, "a1"},
		{"failed", 10, 2, 12, "a1"},
		{"sent", 4, 1, 4, "a1"},
		{"bundled", 5, 8, 3, "a1"},
		{"delivered", 5, 8, 3, "b1"},
	} {
		at := func(n int) *time.Time {
			if n < 0 {
				return nil
			}
			v := origin.Add(time.Duration(n) * time.Minute)
			return &v
		}
		_, err := db.ExecContext(t.Context(), `INSERT INTO outgoing_messages
			(id,message_type,created_at,sent_at,last_status_at,last_status,contact_method_id,user_id,service_id,alert_id,escalation_policy_id)
			SELECT $1,message_type,$2,$3,coalesce($4::timestamptz,$2),$5,contact_method_id,user_id,service_id,alert_id,escalation_policy_id
			FROM outgoing_messages WHERE id=$6`, mixedMessageID(i+1), at(row.created), at(row.sent), at(row.last), row.status, f.messages[row.service])
		require.NoError(t, err)
		if row.last < 0 {
			// The insert trigger requires a history timestamp. A timestamp-only
			// update permits NULL in the message row without changing its status.
			_, err := db.ExecContext(t.Context(), "UPDATE outgoing_messages SET last_status_at=NULL WHERE id=$1", mixedMessageID(i+1))
			require.NoError(t, err)
		}
	}
	provider := gadb.ProviderMessageID{ProviderName: "diagnostic", ExternalID: "synthetic-provider-reference"}
	_, err = db.ExecContext(t.Context(), `UPDATE outgoing_messages SET channel_id=$1, contact_method_id=NULL, user_id=NULL,
		status_details=$2, provider_msg_id=$3, src_value='Synthetic Sender', retry_count=2 WHERE id=$4`,
		channel, "provider echoed "+channelSecret, provider.String(), mixedMessageID(7))
	require.NoError(t, err)
}

func (f *signedReadFixture) messageStats(t *testing.T, actor string, filters map[string]any, origin time.Time) (buckets []graphql2.TimeSeriesBucket, after *string) {
	t.Helper()
	got := f.request(t, "MessageLog time series", actor, messageStatsQuery, map[string]any{"opts": filters, "origin": origin})
	require.Empty(t, got.Errors)
	var conn struct {
		PageInfo graphql2.PageInfo
		Stats    struct{ TimeSeries []graphql2.TimeSeriesBucket }
	}
	require.NoError(t, json.Unmarshal(got.Data["messageLogs"], &conn))
	return conn.Stats.TimeSeries, conn.PageInfo.EndCursor
}

func (f *signedReadFixture) messageLogSearchPrivacy(t *testing.T, origin time.Time) {
	t.Helper()
	const (
		email   = "signed-read-private-a@example.invalid"
		phone   = "+12025550133"
		webhook = "https://example.invalid/signed-private-contact"
	)
	f.secrets = append(f.secrets, phone, webhook)
	phoneCM := c9InsertCM(t, f.h, "signed-diagnostic-phone", "signed-user-a1", "builtin-twilio-sms", "phone_number", phone, true)
	webhookCM := c9InsertCM(t, f.h, "signed-diagnostic-webhook", "signed-user-b1", "builtin-webhook", "webhook_url", webhook, true)
	db := f.h.App().DB()
	_, err := db.ExecContext(t.Context(), "UPDATE outgoing_messages SET contact_method_id=$1 WHERE id=$2", phoneCM, mixedMessageID(9))
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), "UPDATE outgoing_messages SET contact_method_id=$1 WHERE id=$2", webhookCM, mixedMessageID(13))
	require.NoError(t, err)

	for _, fixture := range []struct {
		id    int
		value string
	}{{1, email}, {9, phone}, {13, webhook}} {
		var linked bool
		err := db.QueryRowContext(t.Context(), `SELECT EXISTS (
			SELECT 1 FROM outgoing_messages om JOIN user_contact_methods cm ON cm.id=om.contact_method_id
			WHERE om.id=$1 AND cm.private AND cm.value=$2
		)`, mixedMessageID(fixture.id), fixture.value).Scan(&linked)
		require.NoError(t, err)
		require.True(t, linked, "private stored value must be attached to a message in the test window")
	}

	for _, actor := range []string{"pa-a", "pa-default"} {
		t.Run(actor, func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				query string
				omit  []string
				want  []int
			}{
				{name: "raw email", query: email},
				{name: "raw phone", query: phone},
				{name: "raw webhook", query: webhook},
				{name: "user name", query: "Signed Person b1", want: []int{3, 13}},
				{name: "service name", query: "Signed Service b1", want: []int{3, 13}},
				{name: "channel name", query: "Signed Diagnostic Channel", want: []int{7}},
				{name: "contact method type", query: "sMs", want: []int{9}},
				{name: "channel type", query: "wEbHoOk", omit: []string{mixedMessageID(13)}, want: []int{7}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					filters := map[string]any{
						"search": tc.query, "createdAfter": origin, "createdBefore": origin.Add(12 * time.Minute),
					}
					if len(tc.omit) > 0 {
						filters["omit"] = tc.omit
					}
					want := make([]string, len(tc.want))
					for i, id := range tc.want {
						want[i] = mixedMessageID(id)
					}
					page := f.messagePage(t, actor, filters)
					require.Equal(t, want, diagnosticIDs(page.Nodes))
					require.False(t, page.PageInfo.HasNextPage)
					buckets, after := f.messageStats(t, actor, filters, origin)
					require.Nil(t, after)
					require.Len(t, buckets, 12)
					total := 0
					for _, bucket := range buckets {
						total += bucket.Count
					}
					require.Equal(t, len(want), total)
				})
			}
		})
	}
}

func (f *signedReadFixture) messageLogs(t *testing.T) {
	t.Helper()
	f.addDefaultDiagnosticActor(t, "pa-default", "admin")
	f.addDefaultDiagnosticActor(t, "member-default", "user")
	origin := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	baseFilters := map[string]any{"createdAfter": origin, "createdBefore": origin.Add(10 * time.Minute), "first": 50}
	var original []string
	for _, actor := range []string{"pa-a", "pa-default"} {
		all := f.messagePage(t, actor, baseFilters)
		require.Len(t, all.Nodes, 4)
		for i, label := range []string{"b2", "b1", "a2", "a1"} {
			node := all.Nodes[i]
			require.Equal(t, f.messages[label], node.ID)
			require.NotNil(t, node.AlertID)
			require.NotNil(t, node.ServiceID)
			require.NotNil(t, node.ServiceName)
			require.Equal(t, f.alerts[label], *node.AlertID)
			require.Equal(t, f.h.UUID("signed-service-"+label), *node.ServiceID)
			require.Equal(t, "Signed Service "+label, *node.ServiceName)
			require.Equal(t, "builtin-smtp-email", node.Destination)
			require.Equal(t, "Delivered", node.Status)
		}
		original = diagnosticIDs(all.Nodes)
		got := f.request(t, "PlatformAdmin debugMessages", actor, debugMessageQuery, nil)
		require.Empty(t, got.Errors)
		f.requireDiagnosticPrivacy(t, got.Data["debugMessages"])
		var debug []graphql2.DebugMessage
		require.NoError(t, json.Unmarshal(got.Data["debugMessages"], &debug))
		require.Equal(t, all.Nodes, debug)
		buckets, _ := f.messageStats(t, actor, baseFilters, origin)
		require.Len(t, buckets, 10)
		for i, want := range []int{0, 1, 1, 0, 0, 0, 1, 1, 0, 0} {
			require.Equal(t, want, buckets[i].Count)
		}
	}
	for _, size := range []int{1, 2, 3, 4} {
		f.traverseMessagePages(t, "pa-a", baseFilters, size, original)
	}
	first := f.messagePage(t, "pa-a", map[string]any{"first": 1})
	require.NotNil(t, first.PageInfo.EndCursor)
	replay := maps.Clone(baseFilters)
	replay["after"] = *first.PageInfo.EndCursor
	require.Equal(t, original[1:], diagnosticIDs(f.messagePage(t, "pa-default", replay).Nodes))
	first = f.messagePage(t, "pa-default", map[string]any{"first": 1})
	require.NotNil(t, first.PageInfo.EndCursor)
	replay["after"] = *first.PageInfo.EndCursor
	require.Equal(t, original[1:], diagnosticIDs(f.messagePage(t, "pa-a", replay).Nodes))
	for _, actor := range []string{"member-a", "admin-a", "member-b", "admin-b", "member-default"} {
		f.requireMessageDiagnosticDenial(t, actor, replay, origin)
	}

	legacy, err := search.Cursor(map[string]any{"a": map[string]any{"i": original[0], "n": origin}})
	require.NoError(t, err)
	for _, cursor := range []string{"invalid encoding", legacy} {
		got := f.request(t, "Invalid MessageLog cursor", "pa-a", messageLogQuery, map[string]any{"opts": map[string]any{"after": cursor}})
		require.Len(t, got.Errors, 1)
		require.Contains(t, got.Errors[0].Message, "invalid MessageLog cursor; restart from the first page")
	}

	origin = origin.AddDate(0, 1, 0)
	f.mixedMessages(t, origin)
	window := map[string]any{"createdAfter": origin, "createdBefore": origin.Add(12 * time.Minute)}
	mixed := f.messagePage(t, "pa-a", window)
	want := []string{mixedMessageID(1), mixedMessageID(2), mixedMessageID(3), mixedMessageID(4), mixedMessageID(5),
		mixedMessageID(6), mixedMessageID(7), mixedMessageID(8), mixedMessageID(13), mixedMessageID(9), mixedMessageID(10), mixedMessageID(11)}
	require.Equal(t, want, diagnosticIDs(mixed.Nodes))
	for _, size := range []int{1, 2, 5} {
		f.traverseMessagePages(t, "pa-a", window, size, want)
	}
	channel := mixed.Nodes[6]
	require.Equal(t, "builtin-webhook", channel.Destination)
	require.Equal(t, "Delivered: provider details withheld", channel.Status)
	require.NotNil(t, channel.ProviderID)
	require.NotNil(t, channel.Source)
	require.NotNil(t, channel.SentAt)
	require.Equal(t, "synthetic-provider-reference", *channel.ProviderID)
	require.Equal(t, "Synthetic Sender", *channel.Source)
	require.Equal(t, 2, channel.RetryCount)
	require.Equal(t, "Alert", channel.Type)
	require.Equal(t, origin.Add(8*time.Minute), *channel.SentAt)
	require.Equal(t, origin.Add(10*time.Minute), channel.UpdatedAt)

	filtered := map[string]any{"search": "Signed Service a1", "omit": []string{mixedMessageID(8)},
		"createdAfter": origin.Add(5 * time.Minute), "createdBefore": origin.Add(10 * time.Minute)}
	filteredIDs := []string{mixedMessageID(1), mixedMessageID(2), mixedMessageID(4), mixedMessageID(5), mixedMessageID(6), mixedMessageID(7), mixedMessageID(9)}
	require.Equal(t, filteredIDs, diagnosticIDs(f.messagePage(t, "pa-a", filtered).Nodes))
	f.traverseMessagePages(t, "pa-a", filtered, 2, filteredIDs)
	f.traverseMessagePages(t, "pa-default", map[string]any{"search": "Signed Diagnostic Channel"}, 1, []string{mixedMessageID(7)})
	f.traverseMessagePages(t, "pa-a", map[string]any{"search": "no diagnostic match"}, 1, []string{})
	firstFilters := maps.Clone(filtered)
	firstFilters["first"] = 1
	buckets, after := f.messageStats(t, "pa-a", firstFilters, origin)
	require.NotNil(t, after)
	require.Len(t, buckets, 5)
	for i, count := range []int{1, 1, 1, 3, 1} {
		require.Equal(t, count, buckets[i].Count)
	}
	nextFilters := map[string]any{"first": 2, "after": *after}
	nextBuckets, _ := f.messageStats(t, "pa-default", nextFilters, origin)
	require.Equal(t, buckets, nextBuckets)
	var cursorOpts notification.SearchOptions
	require.NoError(t, search.ParseCursor(*after, &cursorOpts))
	require.NotNil(t, cursorOpts.After)
	ctx := permission.SystemContext(t.Context(), "MessageLogRegression")
	storeBuckets, err := f.h.App().NotificationStore.TimeSeries(ctx, notification.TimeSeriesOpts{
		SearchOptions: cursorOpts, TimeSeriesOrigin: origin, TimeSeriesInterval: time.Minute,
	})
	require.NoError(t, err)
	require.Len(t, storeBuckets, len(buckets))
	for i, bucket := range storeBuckets {
		require.Equal(t, buckets[i].Count, bucket.Count)
		require.True(t, buckets[i].Start.Equal(bucket.Start))
		require.True(t, buckets[i].End.Equal(bucket.End))
	}

	t.Run("search privacy", func(t *testing.T) {
		f.messageLogSearchPrivacy(t, origin)
	})

	for _, actor := range []string{"pa-a", "pa-default"} {
		// Both requests reuse the very same signed Session cookie after COMMIT.
		const orgQuery = "{currentOrganizationContext{isPlatformAdmin homeOrganization{id} homeClassification}}"
		before := f.request(t, "Before committed PlatformAdmin revocation", actor, orgQuery, nil)
		require.Empty(t, before.Errors)
		var previous, current graphql2.CurrentOrganizationContext
		require.NoError(t, json.Unmarshal(before.Data["currentOrganizationContext"], &previous))
		require.True(t, previous.IsPlatformAdmin)
		tx, err := f.h.App().DB().BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(t.Context(), "UPDATE users SET role='user' WHERE id=$1", f.h.UUID("signed-user-"+actor))
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		// The first subsequent request uses the old diagnostic cursor.
		f.requireMessageDiagnosticDenial(t, actor, replay, origin)
		after := f.request(t, "After committed PlatformAdmin revocation", actor, orgQuery, nil)
		require.Empty(t, after.Errors)
		require.NoError(t, json.Unmarshal(after.Data["currentOrganizationContext"], &current))
		require.False(t, current.IsPlatformAdmin)
		require.Equal(t, previous.HomeOrganization, current.HomeOrganization)
		require.Equal(t, previous.HomeClassification, current.HomeClassification)
	}
}
