package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/assignment"
	ds "github.com/target/goalert/deletionsafety"
	collector "github.com/target/goalert/deletionsafety/postgres"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/permission"
)

type previewConsistencyFixture struct {
	input graphql2.DeletionPlanInput
	raw   []assignment.RawTarget
	add   func() ds.Resource
	state func() string
	actor uuid.UUID
}

// Each scenario starts with two genuinely executable roots. The unsupported
// relation is inserted only after obtaining a real Preview/Confirmation, so
// the mutation must independently observe it and reject the whole batch.
func newPreviewConsistencyFixture(t *testing.T, ctx context.Context, db *sql.DB, shape string) previewConsistencyFixture {
	t.Helper()
	snapshot := func(query string, args ...any) func() string {
		// Keep a separate physical connection throughout Preview/Mutation.
		// State assertions therefore observe committed results independently
		// of the business transaction and its connection-release lifecycle.
		observer, err := db.Conn(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, observer.Close()) })
		return func() string {
			var data string
			require.NoError(t, observer.QueryRowContext(ctx, query, args...).Scan(&data))
			return data
		}
	}
	insert := func(kind ds.ResourceKind, query string, args ...any) ds.Resource {
		t.Helper()
		r := ds.Resource{Kind: kind}
		require.NoError(t, db.QueryRowContext(ctx, query+" RETURNING id::text", args...).Scan(&r.ID))
		return r
	}
	switch shape {
	case "service_message":
		f, g := newServiceProfileFixture(t, ctx, db), newServiceProfileFixture(t, ctx, db)
		channel := uuid.New()
		enforcementExec(t, ctx, db, `INSERT INTO notification_channels(id,name,type,value) VALUES($1,($1::uuid)::text,'WEBHOOK',($1::uuid)::text)`, channel)
		return previewConsistencyFixture{
			input: graphql2.DeletionPlanInput{Operation: graphql2.DeletionOperationDeleteResources, Targets: []graphql2.DeletionResourceInput{
				{Type: graphql2.DeletionTargetTypeService, ID: f.service.String()}, {Type: graphql2.DeletionTargetTypeService, ID: g.service.String()},
			}}, raw: serviceProfileInput(f.service, g.service), actor: f.actor,
			add: func() ds.Resource {
				return insert(ds.ResourceOutgoingMessage, `INSERT INTO outgoing_messages(service_id,channel_id,message_type,last_status,sent_at) VALUES($1,$2,'test_notification','sent',now())`, f.service, channel)
			},
			state: snapshot(`SELECT jsonb_build_array(
			 (SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM services s WHERE id IN ($1,$2)),
			 (SELECT jsonb_agg(to_jsonb(m) ORDER BY id) FROM outgoing_messages m WHERE service_id IN ($1,$2)),
			 (SELECT count(*) FROM service_delete_audit_events WHERE outcome='committed'))::text`, f.service, g.service),
		}
	case "schedule_history_open", "schedule_history_ended":
		f, g := newScheduleProfileFixture(t, ctx, db, true), newScheduleProfileFixture(t, ctx, db, true)
		return previewConsistencyFixture{
			input: graphql2.DeletionPlanInput{Operation: graphql2.DeletionOperationDeleteResources, Targets: scheduleProfilePreviewInput(f.schedule, g.schedule)},
			raw:   scheduleProfileInput(f.schedule, g.schedule), actor: f.actor,
			add: func() ds.Resource {
				end := "NULL"
				if shape == "schedule_history_ended" {
					end = "now()-'1h'::interval"
				}
				return insert(ds.ResourceScheduleHistory, `INSERT INTO schedule_on_call_users(schedule_id,user_id,start_time,end_time) VALUES($1,$2,now()-'2h'::interval,`+end+`)`, f.schedule, f.user)
			},
			state: snapshot(`SELECT jsonb_build_array(
			 (SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM schedules s WHERE id IN ($1,$2)),
			 (SELECT jsonb_agg(to_jsonb(h) ORDER BY id) FROM schedule_on_call_users h WHERE schedule_id IN ($1,$2)),
			 (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM schedule_rules r WHERE schedule_id IN ($1,$2)),
			 (SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM user_overrides o WHERE tgt_schedule_id IN ($1,$2)),
			 (SELECT count(*) FROM schedule_rotation_delete_audit_events WHERE outcome='committed'))::text`, f.schedule, g.schedule),
		}
	case "user_closed_cycle":
		f, g := userNativeLifecycle(t, ctx, db, 1, 1, true), userNativeLifecycle(t, ctx, db, 1, 1, true)
		policy, service := uuid.New(), uuid.New()
		enforcementExec(t, ctx, db, `INSERT INTO escalation_policies(id,organization_id,name) VALUES($1,$2,($1::uuid)::text)`, policy, f.org)
		serviceProfileInsert(t, ctx, db, service, f.org, policy)
		aid := serviceProfileAlert(t, ctx, db, service, "closed")
		actor := uuid.New()
		enforcementExec(t, ctx, db, `INSERT INTO users(id,name,role) VALUES($1,'synthetic consistency actor','admin')`, actor)
		enforcementExec(t, ctx, db, `INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count) VALUES($1,$2,'NORMAL',$2,'ORG_MEMBER','EXACTLY_ONE',now(),'preview-consistency',1)`, actor, f.org)
		return previewConsistencyFixture{
			input: graphql2.DeletionPlanInput{Operation: graphql2.DeletionOperationDeleteResources, Targets: userProfilePreview(f.user, g.user)},
			raw:   userProfileInput(f.user, g.user), actor: actor,
			add: func() ds.Resource {
				return insert(ds.ResourceNotificationPolicyCycle, `INSERT INTO notification_policy_cycles(user_id,alert_id) VALUES($1,$2)`, f.user, aid)
			},
			state: snapshot(`SELECT jsonb_build_array(
			 (SELECT jsonb_agg(to_jsonb(u) ORDER BY id) FROM users u WHERE id IN ($1,$2)),
			 (SELECT jsonb_agg(to_jsonb(c) ORDER BY id) FROM notification_policy_cycles c WHERE user_id IN ($1,$2)),
			 (SELECT jsonb_agg(audit_resource_id ORDER BY audit_resource_id) FROM auth_user_sessions WHERE user_id IN ($1,$2)),
			 (SELECT jsonb_agg(id ORDER BY id) FROM user_contact_methods WHERE user_id IN ($1,$2)),
			 (SELECT jsonb_agg(id ORDER BY id) FROM user_notification_rules WHERE user_id IN ($1,$2)),
			 (SELECT count(*) FROM user_delete_audit_events WHERE outcome='committed'),
			 (SELECT count(*) FROM user_delete_audit_effects),
			 (SELECT count(*) FROM user_session_revoke_audit_events WHERE record_kind='success_witness'))::text`, f.user, g.user),
		}
	default:
		t.Fatal("unknown synthetic consistency scenario")
		return previewConsistencyFixture{}
	}
}

// Build the current domain plan without the native feasibility gate. This
// is test evidence, never a guard or authority, and cannot bypass enforcement.
func previewConsistencyPlan(t *testing.T, ctx context.Context, db *sql.DB, input graphql2.DeletionPlanInput) ds.DeletionPlan {
	t.Helper()
	var targets []ds.Resource
	var intent []ds.DestructiveChange
	var fingerprints []string
	collection := ds.Collection{Completeness: ds.DependenciesComplete}
	kinds := map[graphql2.DeletionTargetType]ds.ResourceKind{graphql2.DeletionTargetTypeService: ds.ResourceService, graphql2.DeletionTargetTypeSchedule: ds.ResourceSchedule, graphql2.DeletionTargetTypeUser: ds.ResourceUser}
	for _, target := range input.Targets {
		root := ds.Resource{Kind: kinds[target.Type], ID: target.ID}
		facts, err := collectDeletion(t, ctx, db, root, collector.Limits{})
		require.NoError(t, err)
		targets = append(targets, root)
		intent = append(intent, ds.DestructiveChange{Resource: root, Kind: ds.ChangeDeleted})
		fingerprints = append(fingerprints, facts.ScopeFingerprint)
		collection.Checked = append(collection.Checked, facts.Collection.Checked...)
		collection.Dependencies = append(collection.Dependencies, facts.Collection.Dependencies...)
	}
	fp, err := collector.BatchScopeFingerprint(targets, fingerprints)
	require.NoError(t, err)
	plan, err := ds.BuildPlan(ds.PlanInput{Operation: ds.OperationDeleteResources, Targets: targets, Intent: intent, Collection: collection, ScopeFingerprint: fp}, ds.Budget{})
	require.NoError(t, err)
	require.True(t, plan.CanProceed(), "this scenario isolates the static native capability gap")
	return plan
}

func previewConsistencyRejection(t *testing.T, result string, allowed ...ds.ErrorCode) string {
	t.Helper()
	var response graphql.Response
	require.NoError(t, json.Unmarshal([]byte(result), &response))
	require.JSONEq(t, "null", string(response.Data), "deleteAll is non-nullable")
	require.Len(t, response.Errors, 1)
	code, ok := response.Errors[0].Extensions["code"].(string)
	require.True(t, ok)
	require.Contains(t, allowed, ds.ErrorCode(code))
	return code
}

func TestPostgresDeletionPreviewStaticAuditConsistency(t *testing.T) {
	// The original 309 was the full tail at the time, not a historical checkpoint.
	history, err := loadCanonicalHistory(os.DirFS("."))
	require.NoError(t, err)
	embedded, err := loadEmbeddedHistory()
	require.NoError(t, err)
	require.Equal(t, history.entries, embedded.entries)
	tail := len(history.entries)
	name, database := newPostgresTestDatabaseDetails(t, postgresIntegration(t))
	base, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	db, err := database.OpenDB()
	require.NoError(t, err)
	db.SetMaxOpenConns(4)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	u03NativeIdentity(t, db, name)
	advanceAuditMigration(t, database, 0, tail)
	ctx := permission.SystemContext(base, "PreviewConsistencyNative")
	app := enforcementApp(t, ctx, db)
	require.Equal(t, tail, enforcementCount(t, ctx, db, `SELECT max(canonical_position) FROM ms_oncall_migration_provenance`))
	require.Equal(t, tail, enforcementCount(t, ctx, db, `SELECT count(*) FROM gorp_migrations`))
	require.Equal(t, 3, enforcementCount(t, ctx, db, `SELECT count(*) FROM pg_constraint WHERE contype='f' AND confdeltype='c' AND (
	 (conrelid='outgoing_messages'::regclass AND confrelid='services'::regclass) OR
	 (conrelid='schedule_on_call_users'::regclass AND confrelid='schedules'::regclass) OR
	 (conrelid='notification_policy_cycles'::regclass AND confrelid='users'::regclass))`))
	for _, fk := range []struct{ child, column, parent string }{
		{"outgoing_messages", "service_id", "services"},
		{"schedule_on_call_users", "schedule_id", "schedules"},
		{"notification_policy_cycles", "user_id", "users"},
	} {
		require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM pg_constraint c
            JOIN pg_attribute a ON a.attrelid=c.conrelid AND c.conkey=ARRAY[a.attnum]
            JOIN pg_attribute b ON b.attrelid=c.confrelid AND c.confkey=ARRAY[b.attnum]
            WHERE c.contype='f' AND c.confdeltype='c' AND c.conrelid=$1::regclass
              AND a.attname=$2 AND c.confrelid=$3::regclass AND b.attname='id'`, fk.child, fk.column, fk.parent), fk.column)
	}
	t.Logf("database=%s tail=%d verified all three cascade foreign keys", name, tail)
	for _, shape := range []string{"service_message", "schedule_history_open", "schedule_history_ended", "user_closed_cycle"} {
		t.Run(shape, func(t *testing.T) {
			f := newPreviewConsistencyFixture(t, ctx, db, shape)
			before := f.state()
			p := previewOK(t, previewHTTP(t, ctx, app, f.input, 1, nil))
			require.True(t, p.CanProceed)
			require.Equal(t, before, f.state(), "Preview must not write business or audit state")
			require.Len(t, p.Targets, 2)
			require.NotEmpty(t, p.ImpactVersion)
			initial := previewConsistencyPlan(t, ctx, db, f.input)
			require.Equal(t, initial.ImpactVersion(), p.ImpactVersion)
			require.Equal(t, initial.RequiresConfirmation(), p.RequiresConfirmation)
			confirmation := &graphql2.DeletionSafetyConfirmationInput{ExpectedImpactVersion: p.ImpactVersion, AcknowledgeImpacts: true}

			// Establish the same Human's authority on the affected target before adding the dependency.
			human := previewAdmit(t, base, db, f.actor)
			single := f.input
			single.Targets = single.Targets[:1]
			require.True(t, previewOK(t, previewHTTP(t, human, app, single, 1, nil)).CanProceed)
			require.Equal(t, before, f.state())

			added := f.add()
			after := f.state()
			require.NotEqual(t, before, after)
			current := previewConsistencyPlan(t, ctx, db, f.input)
			require.True(t, slices.ContainsFunc(current.Changes(), func(c ds.PlannedChange) bool {
				return c.Resource == added && c.Kind == ds.ChangeDeleted
			}), "the new dependency must be part of the planned cascade")
			require.NotEqual(t, p.ImpactVersion, current.ImpactVersion())
			fresh := &graphql2.DeletionSafetyConfirmationInput{ExpectedImpactVersion: current.ImpactVersion(), AcknowledgeImpacts: true}
			require.NoError(t, current.Check(fresh.ExpectedImpactVersion, fresh.AcknowledgeImpacts))
			freshCode := previewConsistencyRejection(t, enforcementHTTP(t, ctx, app, f.raw, fresh, false), ds.DeletionUnavailable)
			require.Equal(t, after, f.state())
			oldCode := previewConsistencyRejection(t, enforcementHTTP(t, ctx, app, f.raw, confirmation, false), ds.DeletionUnavailable, ds.DeletionDependencyChanged)
			require.Equal(t, after, f.state())

			for _, input := range []graphql2.DeletionPlanInput{single, f.input} {
				previewRejected(t, previewHTTP(t, ctx, app, input, 1, nil), string(ds.DeletionUnavailable))
				require.Equal(t, after, f.state())
			}
			previewRejected(t, previewHTTP(t, human, app, single, 1, nil), string(ds.DeletionUnavailable))
			require.Equal(t, after, f.state())
			humanCode := previewConsistencyRejection(t, enforcementHTTP(t, human, app, f.raw[:1], nil, false), ds.DeletionUnavailable)
			require.Equal(t, after, f.state())
			t.Logf("added=%s initial previews allowed, subsequent previews unavailable, current=%s old=%s human=%s, snapshots unchanged", shape, freshCode, oldCode, humanCode)
		})
	}
}

func TestPostgresDeletionPreviewMixedUnsupportedAndBlocked(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "PreviewConsistencyNative")
	app := enforcementApp(t, ctx, db)
	f := newServiceProfileFixture(t, ctx, db)
	input := previewInput(graphql2.DeletionTargetTypeService, f.service)
	input.Targets = append(input.Targets, graphql2.DeletionResourceInput{Type: graphql2.DeletionTargetTypeEscalationPolicy, ID: f.policy.String()})
	previewRejected(t, previewHTTP(t, ctx, app, input, 1, nil), string(ds.DeletionUnavailable))
	require.Contains(t, enforcementHTTP(t, ctx, app, []assignment.RawTarget{serviceProfileInput(f.service)[0], {Type: assignment.TargetTypeEscalationPolicy, ID: f.policy.String()}}, nil, false), string(ds.DeletionUnavailable))
	input = previewInput(graphql2.DeletionTargetTypeService, f.service)
	serviceProfileAlert(t, ctx, db, f.service, "active")
	p := previewOK(t, previewHTTP(t, ctx, app, input, 1, nil))
	require.False(t, p.CanProceed)
	require.False(t, p.RequiresConfirmation)
	require.Contains(t, enforcementHTTP(t, ctx, app, serviceProfileInput(f.service), &graphql2.DeletionSafetyConfirmationInput{ExpectedImpactVersion: p.ImpactVersion, AcknowledgeImpacts: true}, false), string(ds.DeletionBlocked))
	g := newServiceProfileFixture(t, ctx, db)
	enforcementExec(t, ctx, db, `INSERT INTO labels(tgt_service_id,key,value) VALUES($1,'synthetic','unsupported')`, g.service)
	previewRejected(t, previewHTTP(t, ctx, app, previewInput(graphql2.DeletionTargetTypeService, g.service), 1, nil), string(ds.DeletionUnavailable))
	require.Contains(t, enforcementHTTP(t, ctx, app, serviceProfileInput(g.service), nil, false), string(ds.DeletionUnavailable))
	serviceProfileNoSuccess(t, ctx, db)
}

func TestPostgresDeletionPreviewScheduleAuditShape(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "PreviewConsistencyNative")
	app := enforcementApp(t, ctx, db)
	f := newScheduleProfileFixture(t, ctx, db, false)
	var data map[string]any
	require.NoError(t, json.Unmarshal([]byte(scheduleProfileJSON(f)), &data))
	envelope := data["V1"].(map[string]any)["TemporarySchedules"].([]any)[0].(map[string]any)
	envelope["Shifts"].([]any)[0].(map[string]any)["Start"] = f.now.Add(time.Hour)
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	scheduleProfileData(t, ctx, db, f, string(raw))
	// Collector's effective interval is valid, but frozen B2 requires raw
	// containment. Neither path may silently trim the real configuration.
	version := scheduleProfileVersion(t, ctx, db, f.schedule)
	before := jsonWriterData(t, ctx, db, f.schedule)
	previewRejected(t, previewHTTP(t, ctx, app, previewInput(graphql2.DeletionTargetTypeSchedule, f.schedule), 1, nil), string(ds.DeletionUnavailable))
	require.Contains(t, enforcementHTTP(t, ctx, app, scheduleProfileInput(f.schedule), &graphql2.DeletionSafetyConfirmationInput{ExpectedImpactVersion: version, AcknowledgeImpacts: true}, false), string(ds.DeletionUnavailable))
	require.Equal(t, before, jsonWriterData(t, ctx, db, f.schedule))
	scheduleProfileNoSuccess(t, ctx, db)
}
