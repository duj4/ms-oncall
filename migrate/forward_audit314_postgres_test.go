package migrate

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	ep "github.com/target/goalert/escalation/deleteaudit"
	keyaudit "github.com/target/goalert/integrationkey/deleteaudit"
	override "github.com/target/goalert/override/deleteaudit"
	sr "github.com/target/goalert/schedule/deleteaudit"
	coverage "github.com/target/goalert/schedule/jsonupdateaudit"
	oncall "github.com/target/goalert/schedule/oncallupdateaudit"
	update "github.com/target/goalert/schedule/updateaudit"
	service "github.com/target/goalert/service/deleteaudit"
	serviceaudit "github.com/target/goalert/service/updateaudit"
	cmnr "github.com/target/goalert/user/cmnrdeleteaudit"
)

// Keep real typed values in memory. Compare the wire representation and
// the complete JSON projection separately, without logging their contents.
type audit314Column struct {
	name     string
	oid      uint32
	modifier int32
	format   int16
}

type audit314Rows struct {
	columns []audit314Column
	values  [][][]byte
}

func readAudit314(t *testing.T, c *pgx.Conn, name string, before, addColumn bool) audit314Rows {
	t.Helper()
	ctx := t.Context()
	rel := pgx.Identifier{"public", name}.Sanitize()
	var present, nullableUUID bool
	require.NoError(t, c.QueryRow(ctx, `SELECT count(*)=1, count(*) FILTER(WHERE NOT attnotnull AND atttypid='uuid'::regtype)=1
 FROM pg_attribute WHERE attrelid=$1::regclass AND attname='represented_human_id' AND NOT attisdropped`, rel).Scan(&present, &nullableUUID))
	if !before && addColumn {
		var allNull bool
		require.NoError(t, c.QueryRow(ctx, "SELECT bool_and(represented_human_id IS NULL AND to_jsonb(e) ? 'represented_human_id' AND to_jsonb(e)->'represented_human_id'='null'::jsonb) FROM "+rel+" e").Scan(&allNull))
		require.True(t, allNull, name)
	}
	wantColumn := name != "alert_logs" && (!before || !addColumn)
	require.Equal(t, wantColumn, present, name)
	require.Equal(t, wantColumn, nullableUUID, name)

	// Only these eleven tables acquire a column. Synthesize exactly its
	// expected SQL and JSON values on the 313 side. Never strip a field.
	projection := "e.*,to_jsonb(e)::text AS projection"
	if before && addColumn {
		projection = `e.*,NULL::uuid AS represented_human_id,
   (to_jsonb(e) || '{"represented_human_id":null}'::jsonb)::text AS projection`
	}
	key := "event_id"
	if name == "alert_logs" {
		key = "id"
	}
	rows, err := c.Query(ctx, "SELECT "+projection+" FROM "+rel+" e ORDER BY "+key)
	require.NoError(t, err)
	defer rows.Close()
	var result audit314Rows
	for _, f := range rows.FieldDescriptions() {
		result.columns = append(result.columns, audit314Column{f.Name, f.DataTypeOID, f.TypeModifier, f.Format})
	}
	for rows.Next() {
		var row [][]byte
		for _, v := range rows.RawValues() {
			row = append(row, bytes.Clone(v))
		}
		result.values = append(result.values, row)
	}
	require.NoError(t, rows.Err())
	require.NotEmpty(t, result.values, name)
	return result
}

func (want audit314Rows) matches(got audit314Rows) bool {
	return reflect.DeepEqual(want.columns, got.columns) && reflect.DeepEqual(want.values, got.values)
}

func checkAudit314Controls(t *testing.T, want, got audit314Rows) {
	t.Helper()
	// Mutate only a detached observation, never an append-only audit row.
	for _, name := range []string{"service_id", "actor_id", "represented_human_id", "reason_code", "projection"} {
		i := 0
		for i < len(got.columns) && got.columns[i].name != name {
			i++
		}
		require.Less(t, i, len(got.columns))
		saved := got.values[0][i]
		if name == "represented_human_id" {
			require.Nil(t, saved)
		} else {
			require.NotNil(t, saved)
		}
		switch name {
		case "projection":
			got.values[0][i] = bytes.Replace(saved, []byte(`"represented_human_id"`), []byte(`"other_key"`), 1)
			require.False(t, want.matches(got), "missing JSON key")
			got.values[0][i] = bytes.Replace(saved, []byte(`"represented_human_id": null`), []byte(`"represented_human_id": "null"`), 1)
		case "reason_code":
			got.values[0][i] = []byte("different")
		default:
			got.values[0][i] = make([]byte, 16)
		}
		require.False(t, want.matches(got), name)
		got.values[0][i] = saved
	}
	got.columns[0].oid++
	require.False(t, want.matches(got), "changed SQL type")
	got.columns[0].oid--
	require.Len(t, got.values, 2)
	got.values[1] = got.values[0]
	require.False(t, want.matches(got), "equal count, different multiplicity")
	got.values = got.values[:1]
	require.False(t, want.matches(got), "missing event")
	t.Log("314 rejected changed actor, object, reason, type, non-NULL, missing key, JSON string, duplicate replacement and lost row")
}

func TestPostgresForwardAudit314(t *testing.T) {
	ctx, database, db := boundedAuditDB(t, 313)
	f := newBoundedFixture(t, ctx, db)
	svc, policy, resource := uuid.New(), uuid.New(), uuid.New()
	tx := userPhaseATx(t, ctx, db)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := tx.ExecContext(ctx, query, args...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO escalation_policies(id,organization_id,name) VALUES($1,$2,'history')`, policy, f.org)
	exec(`INSERT INTO services(id,organization_id,escalation_policy_id,name) VALUES($1,$2,$3,'history')`, svc, f.org, policy)
	// The current global writer already names the 314 column. Use the
	// historical insert shape while enforcing all constraints at 313.
	exec(`INSERT INTO global_root_create_audit_events
 (event_id,attempt_id,request_id,actor_id,home_organization_id,organization_role,root_type,root_id,target_organization_id,outcome,reason_code,occurred_at,authority_role)
 VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),$1,$2,'ORG_ADMIN','service',$3,$2,'committed','created',now(),'platform_admin')`, f.actor, f.org, svc)
	for range 2 {
		require.NoError(t, serviceaudit.Append(ctx, tx, serviceaudit.Event{
			EventID: uuid.New(), AttemptID: uuid.New(), RequestID: uuid.New(), ActorKind: "human", ActorID: f.actor, HomeOrganizationID: f.org,
			AuthoritySource: "current_local_user_organization_at_admission", AuthorityRole: "org_admin", OrganizationRole: "ORG_ADMIN",
			ServiceID: svc, TargetOrganizationID: f.org, Outcome: "committed", Reason: "updated", OccurredAt: time.Now()}))
	}
	require.NoError(t, update.Append(ctx, tx, f.event(update.ScheduleUpdate)))
	rot := f.event(update.RotationUpdate)
	var err error
	rot.Before, err = update.CaptureRotation(ctx, tx, f.rotation)
	require.NoError(t, err)
	rot.RequestedFields = update.RotationUserIDs
	exec(`INSERT INTO rotation_participants(id,rotation_id,user_id) VALUES(gen_random_uuid(),$1,$2)`, f.rotation, f.actor)
	rot.After, err = update.CaptureRotation(ctx, tx, f.rotation)
	require.NoError(t, err)
	require.NoError(t, update.Append(ctx, tx, rot))
	require.NoError(t, service.Append(ctx, tx, serviceDeleteDBEvent()))
	require.NoError(t, cmnr.Append(ctx, tx, cmnrDBEvent()))
	require.NoError(t, override.Append(ctx, tx, uoSchemaEvent()))
	require.NoError(t, ep.Append(ctx, tx, sd5SchemaEvent()))
	for _, e := range []sr.Event{sd6SchemaEvent(sr.Schedule), sd6SchemaEvent(sr.Rotation), u03SchemaEvent()} {
		require.NoError(t, sr.Append(ctx, tx, e))
	}
	require.NoError(t, keyaudit.Append(ctx, tx, keyaudit.Event{
		SchemaVersion: 1, EventID: uuid.New(), RequestID: uuid.New(), ExecutionID: uuid.New(), AttemptID: uuid.New(), RecordKind: "success_witness",
		ResourceID: resource, ParentServiceID: svc, TargetOrganizationID: f.org, TargetOrgResolution: "known_normal",
		Provenance: "EXPLICIT", DeletionMechanism: "explicit_sql", Cause: "explicit_target", ActorKind: "internal_system",
		AuthoritySource: "trusted_internal_system", AuthorityRole: "internal_system", OrganizationRole: "unknown", Outcome: "committed", Reason: "deleted", OccurredAt: time.Now()}))
	exec(`INSERT INTO product_audit_events(event_id,request_id,attempt_id,occurred_at,actor_kind,authority_source,
  authority_role,organization_role,operation,outcome,reason_code,target_id,target_organization_id)
  VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),now(),'unknown','unknown','unknown','unknown',
  'integration_key.revoke','validation_failed','invalid_fields',$1,$2)`, resource, f.org)
	exec(`WITH a AS (INSERT INTO alerts(service_id,summary,status) VALUES($1,'audit sample','closed') RETURNING id)
  INSERT INTO alert_logs(alert_id,event,message,audit_target_organization_id,product_audit)
  SELECT id,'created','history',$2,jsonb_build_object('actor_kind','human','actor_id',$3::uuid,'actor_home_organization_id',$2::uuid,
  'authority_source','current_local_user_organization_at_admission','authority_role','org_admin','organization_role','ORG_ADMIN',
  'operation','alert.create','request_id',gen_random_uuid(),'attempt_id',gen_random_uuid(),'outcome','committed') FROM a`, svc, f.org, f.actor)

	b := []coverage.Coverage{{Kind: "temporary", Start: "0", End: "100"}}
	a := []coverage.Coverage{{Kind: "temporary", Start: "0", End: "30"}, {Kind: "temporary", Start: "70", End: "100"}}
	diff, err := coverage.Diff(b, a)
	require.NoError(t, err)
	require.NoError(t, coverage.Append(ctx, tx, coverage.Event{
		Version: 1, EventID: uuid.New(), RequestID: uuid.New(), AttemptID: uuid.New(), ActorKind: "internal_system", AuthoritySource: "trusted_internal_system",
		AuthorityRole: "internal_system", OrganizationRole: "unknown", ScheduleID: f.schedule, OrganizationID: f.org, EnvelopeID: 1, Operation: coverage.Clear,
		Mode: "clear", OccurredAt: time.Now(), Before: b, After: a, Effects: diff}))
	rules := []oncall.Rule{{ID: f.schedule.String() + ":0", Channel: uuid.NewString(), Time: "09:00", Weekdays: "0111110"}}
	empty := []oncall.Rule{}
	effects, err := oncall.Diff(f.schedule, rules, empty)
	require.NoError(t, err)
	require.NoError(t, oncall.Append(ctx, tx, oncall.Event{
		Version: 1, EventID: uuid.New(), RequestID: uuid.New(), AttemptID: uuid.New(), ActorKind: "internal_system", AuthoritySource: "trusted_internal_system",
		AuthorityRole: "internal_system", OrganizationRole: "unknown", ScheduleID: f.schedule, OrganizationID: f.org, EnvelopeID: 1, Operation: oncall.Operation,
		OccurredAt: time.Now(), Before: rules, After: empty, Effects: effects}))
	require.NoError(t, tx.Commit())

	c, err := database.Connect(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	tables := []string{
		"product_audit_events", "global_root_create_audit_events", "service_update_audit_events", "service_delete_audit_events",
		"schedule_rotation_update_audit_events", "schedule_rotation_delete_audit_events", "escalation_policy_delete_audit_events",
		"integration_key_delete_audit_events", "user_override_delete_audit_events", "schedule_json_update_audit_events", "schedule_oncall_update_audit_events",
		// These two change constraints only. CMNR already had the column.
		"user_cmnr_delete_audit_events", "alert_logs",
	}
	before := make(map[string]audit314Rows)
	added := func(table string) bool { return table != "user_cmnr_delete_audit_events" && table != "alert_logs" }
	for _, table := range tables {
		before[table] = readAudit314(t, c, table, true, added(table))
	}
	n, err := Connector(database.Connect).Up(ctx, "personal-graphql-api-key")
	require.NoError(t, err)
	require.Equal(t, 1, n)
	for _, table := range tables {
		got := readAudit314(t, c, table, false, added(table))
		require.True(t, before[table].matches(got), table)
		t.Logf("314 %s rows=%d columns=%d added=%t typed values and JSON verified", table, len(got.values), len(got.columns)-1, added(table))
		if table == "service_update_audit_events" {
			checkAudit314Controls(t, before[table], got)
		}
	}
	var related bool
	require.NoError(t, c.QueryRow(ctx, `SELECT
 (SELECT count(*)=2 FROM service_update_audit_events e JOIN services s ON e.service_id=s.id AND e.target_organization_id=s.organization_id WHERE e.actor_id=$1)
 AND EXISTS (SELECT FROM schedule_rotation_update_audit_events WHERE target_id=$2 AND actor_id=$1 AND target_type='schedule')
 AND EXISTS (SELECT FROM schedule_rotation_update_audit_events WHERE target_id=$3 AND actor_id=$1 AND target_type='rotation'
 AND before_user_ids=ARRAY[$4::uuid] AND after_user_ids=ARRAY[$4::uuid,$1::uuid])
 AND EXISTS (SELECT FROM alert_logs WHERE product_audit IS NOT NULL AND NOT product_audit ? 'represented_human_id')
 AND NOT EXISTS (SELECT FROM users WHERE personal_key_authority_version IS DISTINCT FROM 1)`, f.actor, f.schedule, f.rotation, f.user).Scan(&related))
	require.True(t, related)
}
