package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/permission"
	sraudit "github.com/target/goalert/schedule/deleteaudit"
	audit "github.com/target/goalert/schedule/jsonupdateaudit"
)

// Have PostgreSQL normalize just the published table definitions on a
// transaction-local copy. No expectations come from the migrated catalog.
func scheduleDeleteConstraints(t *testing.T, db *sql.DB, position int) {
	t.Helper()
	ctx := t.Context()
	tx := userPhaseATx(t, ctx, db)
	const table = "schedule_rotation_delete_audit_events"
	ddl := func(file, marker, stmt string) {
		t.Helper()
		raw, err := migrationFS.ReadFile("migrations/" + file)
		require.NoError(t, err)
		up, _, ok := strings.Cut(string(raw), "-- +migrate Down")
		require.True(t, ok)
		_, rest, ok := strings.Cut(up, marker+table)
		require.True(t, ok)
		body, _, ok := strings.Cut(rest, ";")
		require.True(t, ok)
		_, err = tx.ExecContext(ctx, stmt+" pg_temp."+table+body)
		require.NoError(t, err)
	}
	ddl("20261112095242-schedule-rotation-delete-audit.sql", "CREATE TABLE ", "CREATE TEMP TABLE")
	ddl("20261115004448-schedule-target-update-delete-audit-v2.sql", "ALTER TABLE ", "ALTER TABLE")
	definitions := func(schema string) map[string]string {
		t.Helper()
		var raw []byte
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT jsonb_object_agg(conname,pg_get_constraintdef(oid))
   FROM pg_constraint WHERE conrelid=$1::regclass`, schema+"."+table).Scan(&raw))
		var result map[string]string
		require.NoError(t, json.Unmarshal(raw, &result))
		return result
	}
	want := definitions("pg_temp")
	// The original inventory includes the primary key alongside 22 CHECKs.
	require.Len(t, want, 23)
	require.Equal(t, "PRIMARY KEY (event_id)", want[table+"_pkey"])
	if position >= 314 {
		ddl("20261206154550-personal-graphql-api-key.sql", "ALTER TABLE public.", "ALTER TABLE")
		updated := definitions("pg_temp")
		for _, suffix := range []string{"actor_kind_check", "check5", "check6"} {
			key := table + "_" + suffix
			require.NotEqual(t, want[key], updated[key])
			want[key] = updated[key]
		}
		const added = "schedule_rotation_delete_personal_key_actor"
		require.Contains(t, updated[added], "represented_human_id")
		want[added] = updated[added]
		require.Len(t, want, 24)
	}
	require.Equal(t, want, definitions("public"))
	// Preserve the original relation family check, including unvalidated
	// constraints and any unexpected sibling table.
	var count int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint c JOIN pg_class r ON r.oid=c.conrelid
  WHERE r.relnamespace='public'::regnamespace AND r.relname LIKE 'schedule_rotation_delete_audit%'`).Scan(&count))
	require.Equal(t, len(want), count)
	require.NoError(t, tx.Rollback())
	t.Logf("%d: verified %d Schedule/Rotation CHECK definitions and event primary key", position, len(want)-1)
}

func TestPostgresScheduleJSONMigration308AndRawConstraints(t *testing.T) {
	ctx, uri, db := boundedAuditDB(t, 307)
	var version string
	require.NoError(t, db.QueryRowContext(ctx, `SHOW server_version`).Scan(&version))
	require.Equal(t, "17.11", version)
	c := forwardObserver(t, Connector(uri.Connect))
	checkForward(t, c, `SELECT to_regclass('schedule_json_update_audit_events') IS NULL`)
	advanceAuditMigration(t, uri, 307, 307)
	scheduleDeleteConstraints(t, db, 307)
	advanceAuditMigration(t, uri, 307, 308)
	scheduleDeleteConstraints(t, db, 308)
	b := []audit.Coverage{{Kind: "temporary", Start: "0", End: "100"}}
	a := []audit.Coverage{{Kind: "temporary", Start: "0", End: "30"}, {Kind: "temporary", Start: "70", End: "100"}}
	effects, err := audit.Diff(b, a)
	require.NoError(t, err)
	require.Equal(t, []audit.Effect{{Coverage: audit.Coverage{Kind: "temporary", Start: "30", End: "70"}, Change: "coverage_removed", Source: "EXPLICIT"}}, effects)
	e := audit.Event{Version: 1, EventID: uuid.New(), RequestID: uuid.New(), AttemptID: uuid.New(), ActorKind: "internal_system", AuthoritySource: "trusted_internal_system", AuthorityRole: "internal_system", OrganizationRole: "unknown", ScheduleID: uuid.New(), OrganizationID: uuid.New(), EnvelopeID: 1, Operation: audit.Clear, Mode: "clear", OccurredAt: time.Now(), Before: b, After: a, Effects: effects}
	tx := userPhaseATx(t, ctx, db)
	require.NoError(t, audit.Append(ctx, tx, e))
	require.NoError(t, audit.Append(ctx, tx, e))
	require.NoError(t, tx.Commit())
	require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM schedule_json_update_audit_events`))
	const table = "schedule_json_update_audit_events"
	checkForward(t, c, `SELECT schema_version=1 AND request_id=$2 AND attempt_id=$3 AND root_type='schedule'
  AND operation='clearTemporarySchedules' AND update_mode='clear' AND schedule_id=$4 AND organization_id=$5
  AND envelope_id=1 AND occurred_at=$6 AND actor_kind='internal_system' AND actor_id IS NULL AND home_organization_id IS NULL
  AND authority_source='trusted_internal_system' AND authority_role='internal_system' AND organization_role='unknown'
  AND before_coverage=$7::jsonb AND after_coverage=$8::jsonb AND effects=$9::jsonb AND effect_count=1
  FROM schedule_json_update_audit_events WHERE event_id=$1`, e.EventID, e.RequestID, e.AttemptID, e.ScheduleID, e.OrganizationID, e.OccurredAt.UTC().Truncate(time.Microsecond), b, a, effects)
	want := readAudit314(t, c, table, true, true)
	cases := map[string]map[string]any{
		"version": {"schema_version": 2}, "root_delete": {"operation": "schedule.delete"}, "root": {"root_type": "user"}, "mode": {"update_mode": "set"},
		"actor": {"actor_kind": "human"}, "missing_actor": {"actor_id": uuid.NewString()}, "zero_identity": {"schedule_id": uuid.Nil.String()}, "empty_envelope": {"envelope_id": 0},
		"null_before": {"before_coverage": nil}, "wrong_shape": {"before_coverage": map[string]any{}}, "null_after": {"after_coverage": nil},
		"invalid_range":  {"after_coverage": []audit.Coverage{{Kind: "temporary", Start: "10", End: "0"}}},
		"outside_range":  {"after_coverage": []audit.Coverage{{Kind: "temporary", Start: "-62135596800000000001", End: "0"}}},
		"missing_effect": {"effects": []audit.Effect{}, "effect_count": 0}, "wrong_count": {"effect_count": 0},
		"duplicate_effect":        {"effects": []audit.Effect{effects[0], effects[0]}, "effect_count": 2},
		"bad_source":              {"effects": []map[string]any{{"kind": "temporary", "user_id": "", "start_ns": "30", "end_ns": "70", "change": "coverage_removed", "source": "CASCADE"}}},
		"added_in_clear":          {"before_coverage": a, "after_coverage": b, "effects": []map[string]any{{"kind": "temporary", "user_id": "", "start_ns": "30", "end_ns": "70", "change": "coverage_added", "source": "EXPLICIT"}}},
		"incomplete_projection":   {"after_coverage": []map[string]any{{"kind": "temporary", "start_ns": "0", "end_ns": "30"}}},
		"unknown_field":           {"after_coverage": []map[string]any{{"kind": "temporary", "user_id": "", "start_ns": "0", "end_ns": "30", "secret": "synthetic-forbidden-field"}}},
		"shift_without_temporary": {"after_coverage": []audit.Coverage{{Kind: "fixed_shift", UserID: uuid.NewString(), Start: "0", End: "30"}}},
	}
	const insertRaw = `INSERT INTO schedule_json_update_audit_events
   SELECT (jsonb_populate_record(NULL::schedule_json_update_audit_events,to_jsonb(a)||$2::jsonb)).*
   FROM schedule_json_update_audit_events a WHERE event_id=$1`
	reject := func(t *testing.T, name string, before314 bool) {
		t.Helper()
		patch := cases[name]
		tx := userPhaseATx(t, ctx, db)
		// Prove that the same insert succeeds with only fresh identifiers,
		// and that even this first write disappears on rollback.
		control, err := json.Marshal(map[string]any{"event_id": uuid.NewString(), "attempt_id": uuid.NewString()})
		require.NoError(t, err)
		result, err := tx.ExecContext(ctx, insertRaw, e.EventID, control)
		require.NoError(t, err)
		n, err := result.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
		patch["event_id"] = uuid.NewString()
		patch["attempt_id"] = uuid.NewString()
		raw, err := json.Marshal(patch)
		require.NoError(t, err)
		_, err = tx.ExecContext(ctx, insertRaw, e.EventID, raw)
		if name == "null_before" || name == "null_after" {
			pg := requireSQLState(t, err, "23502")
			require.Equal(t, table, pg.TableName)
			require.Equal(t, strings.TrimPrefix(name, "null_")+"_coverage", pg.ColumnName)
		} else {
			suffix := map[string]string{
				"version": "schema_version_check", "root_delete": "check", "root": "root_type_check", "mode": "check",
				"actor": "check4", "missing_actor": "check4", "zero_identity": "schedule_id_check", "empty_envelope": "envelope_id_check",
				"wrong_shape": "before_coverage_check", "invalid_range": "after_coverage_check", "outside_range": "after_coverage_check",
				"missing_effect": "check1", "wrong_count": "check2", "duplicate_effect": "check1", "bad_source": "check1", "added_in_clear": "check3",
				"incomplete_projection": "after_coverage_check", "unknown_field": "after_coverage_check", "shift_without_temporary": "after_coverage_check",
			}[name]
			pg := requireSQLState(t, err, "23514")
			require.Equal(t, table, pg.TableName)
			require.Equal(t, table+"_"+suffix, pg.ConstraintName, name)
		}
		require.NoError(t, tx.Rollback())
		require.True(t, want.matches(readAudit314(t, c, table, before314, true)), name)
		t.Logf("%s: valid control and rejected insert rolled back, original row unchanged", name)
	}
	for name := range cases {
		t.Run(name, func(t *testing.T) { reject(t, name, true) })
	}
	checkConflict := func(before314 bool) {
		t.Helper()
		conflict := e
		conflict.RequestID = uuid.New()
		require.NoError(t, conflict.Validate())
		tx := userPhaseATx(t, ctx, db)
		require.ErrorIs(t, audit.Append(ctx, tx, conflict), audit.ErrInvalid)
		require.NoError(t, tx.Rollback())
		require.True(t, want.matches(readAudit314(t, c, table, before314, true)))
	}
	checkConflict(true)
	advanceAuditMigration(t, uri, 308, 313)
	scheduleDeleteConstraints(t, db, 313)
	require.True(t, want.matches(readAudit314(t, c, table, true, true)))
	advanceAuditMigration(t, uri, 313, 314)
	scheduleDeleteConstraints(t, db, 314)
	require.True(t, want.matches(readAudit314(t, c, table, false, true)))
	advanceAuditMigration(t, uri, 314, len(Names()))
	scheduleDeleteConstraints(t, db, len(Names()))
	require.True(t, want.matches(readAudit314(t, c, table, false, true)))
	tx = userPhaseATx(t, ctx, db)
	require.NoError(t, audit.Append(ctx, tx, e))
	require.NoError(t, tx.Commit())
	require.True(t, want.matches(readAudit314(t, c, table, false, true)))
	checkConflict(false)
	// Recheck the same cases at the tail without duplicating subtest names.
	for name := range cases {
		reject(t, name, false)
	}
	t.Log("exact replay, conflict rollback and coverage removal preserved through the tail")
}

func TestPostgresScheduleJSONUpdateVersionDrift(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "ScheduleJSONContractTest")
	f := newUserPhaseAFixture(t, ctx, db)
	app := updateNativeApp(t, ctx, db)
	app.ScheduleStore = f.schedules
	app.UserStore = f.users
	id := f.newSchedule(t, ctx)
	temp := userPhaseATemp(f.user)
	require.NoError(t, f.schedules.SetTemporaryScheduleScoped(ctx, nil, id, temp, &f.org))
	input := map[string]any{"scheduleID": id.String(), "start": temp.Start, "end": temp.End}
	p, errs := scheduleJSONHTTP(t, ctx, app, input, true, false)
	require.Empty(t, errs)
	input["confirmation"] = scheduleJSONConfirm(p)
	before := scheduleJSONInventory(t, ctx, db, id)
	input["end"] = temp.End.Add(time.Hour)
	_, errs = scheduleJSONHTTP(t, ctx, app, input, true, true)
	require.NotEmpty(t, errs)
	require.Equal(t, before, scheduleJSONInventory(t, ctx, db, id))
	input["end"] = temp.End
	enforcementExec(t, ctx, db, `UPDATE schedules SET time_zone='Asia/Shanghai' WHERE id=$1`, id)
	_, errs = scheduleJSONHTTP(t, ctx, app, input, true, true)
	require.NotEmpty(t, errs)
	require.Equal(t, before, scheduleJSONInventory(t, ctx, db, id))
}

// A concurrent read of the audit and JSON cannot see only one committed side.
func scheduleJSONNoPartial(t *testing.T, ctx context.Context, db *sql.DB, id uuid.UUID, old string) {
	t.Helper()
	require.Equal(t, old, scheduleJSONInventory(t, ctx, db, id))
}

func TestPostgresScheduleJSON308AuditCoexistence(t *testing.T) { checkScheduleAuditBoundary(t, false) }

// Exercise the same refusal and data assertions at a compatible prefix,
// independently of the historical tail test and its later prerequisites.
func TestPostgresForwardScheduleAudit(t *testing.T) { checkScheduleAuditBoundary(t, true) }

func checkScheduleAuditBoundary(t *testing.T, boundary bool) {
	ctx, uri, db := boundedAuditDB(t, 307)
	// Existing accepted v1/v2 appenders, with all their original validators.
	scheduleV1, rotationV1, updateV2 := sd6SchemaEvent(sraudit.Schedule), sd6SchemaEvent(sraudit.Rotation), u03SchemaEvent()
	for _, e := range []sraudit.Event{scheduleV1, rotationV1, updateV2} {
		u03SchemaAppend(t, db, e)
	}
	before := u03HistoryRows(t, db)
	m := Connector(uri.Connect)
	c := forwardObserver(t, m)
	requireAdvance(t, ctx, m, Names()[308-1], 1)
	require.Equal(t, before, u03HistoryRows(t, db), "old audit rows must be byte-equivalent after 308")
	checkForward(t, c, `SELECT NOT EXISTS(SELECT FROM escalation_policy_delete_audit_events)
		AND count(*)=3 FROM schedule_rotation_delete_audit_events`)
	var want audit314Rows
	if !boundary {
		want = readAudit314(t, c, "schedule_rotation_delete_audit_events", true, true)
		requireAdvance(t, ctx, m, "", len(Names())-308)
		require.True(t, want.matches(readAudit314(t, c, "schedule_rotation_delete_audit_events", false, true)))
	}
	for _, e := range []sraudit.Event{scheduleV1, rotationV1, updateV2} {
		u03SchemaAppend(t, db, e)
	}
	if boundary {
		require.Equal(t, before, u03HistoryRows(t, db), "exact old-event replay remains idempotent")
	} else {
		require.True(t, want.matches(readAudit314(t, c, "schedule_rotation_delete_audit_events", false, true)), "exact old-event replay remains idempotent")
	}
	added := []sraudit.Event{sd6SchemaEvent(sraudit.Schedule), sd6SchemaEvent(sraudit.Rotation), u03SchemaEvent()}
	for _, e := range added {
		u03SchemaAppend(t, db, e)
	}
	for _, table := range []string{"schedule_rotation_delete_audit_events", "schedule_json_update_audit_events"} {
		for _, statement := range []string{"UPDATE " + table + " SET operation=operation", "DELETE FROM " + table, "TRUNCATE " + table} {
			_, err := db.ExecContext(ctx, statement)
			require.Error(t, err)
			jsonWriterCode(t, err, "55000")
		}
	}
	requireLowerTarget(t, ctx, m, Names()[307-1])
	if boundary {
		requireAdvance(t, ctx, m, Names()[308-1], 0)
	} else {
		require.NoError(t, m.VerifyIsLatest(ctx))
		checkForward(t, c, "SELECT bool_and(represented_human_id IS NULL) FROM schedule_rotation_delete_audit_events")
	}
	checkForward(t, c, `SELECT NOT EXISTS(SELECT FROM escalation_policy_delete_audit_events)
		AND count(*)=6 FROM schedule_rotation_delete_audit_events`)
	for _, e := range append(added, scheduleV1, rotationV1, updateV2) {
		checkForward(t, c, `SELECT schema_version=$2 AND root_id=$3 AND operation=$4 AND target_organization_id=$5
			AND actor_kind='internal_system' AND actor_id IS NULL AND outcome='committed'
			FROM schedule_rotation_delete_audit_events WHERE event_id=$1`,
			e.EventID, e.SchemaVersion, e.RootID, e.Operation, e.TargetOrganizationID)
	}
	t.Log("three original events, exact replay and three distinct new events verified")
}
