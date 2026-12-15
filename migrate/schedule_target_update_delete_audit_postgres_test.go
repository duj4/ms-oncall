package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	epaudit "github.com/target/goalert/escalation/deleteaudit"
	sraudit "github.com/target/goalert/schedule/deleteaudit"
)

// The Runner verifies instance identity on each physical connection. This test
// also checks the actual target database and transport used by the fixture.
func u03NativeIdentity(t *testing.T, db *sql.DB, name string) {
	t.Helper()
	var version, database string
	var socketOnly bool
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT current_setting('server_version'),current_database(),inet_server_addr() IS NULL AND current_setting('listen_addresses') = ''`).Scan(&version, &database, &socketOnly))
	require.Equal(t, "17.11", version)
	require.Equal(t, name, database)
	require.True(t, socketOnly)
}

func u03SchemaEvent() sraudit.Event {
	e := sd6SchemaEvent(sraudit.Schedule)
	e.SchemaVersion, e.EffectsVersion, e.Operation = 2, 2, sraudit.ScheduleTargetUpdate
	e.Reason, e.Cause = "children_deleted", "update_induced"
	id := uuid.New()
	e.Effects = []sraudit.Effect{{EffectID: uuid.New(), ResourceType: sraudit.Rule, RootID: e.RootID, TargetOrganizationID: e.TargetOrganizationID,
		ResourceUUID: &id, Relation: "schedule.schedule_rule", Change: "deleted", Provenance: "EXPLICIT", DeletionMechanism: "explicit_sql", Cause: "update_induced",
		RuleDeletion: &sraudit.RuleDeleteDetail{ScheduleID: e.RootID, TargetKind: "user", TargetID: uuid.New()}}}
	return e
}

func u03SchemaAppend(t *testing.T, db *sql.DB, e sraudit.Event) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, sraudit.Append(t.Context(), tx, e))
	require.NoError(t, tx.Commit())
}

func u03HistoryRows(t *testing.T, db *sql.DB) string {
	t.Helper()
	var rows string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT jsonb_build_object('ep',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY event_id),'[]') FROM escalation_policy_delete_audit_events e),'sr',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY event_id),'[]') FROM schedule_rotation_delete_audit_events e))::text`).Scan(&rows))
	return rows
}

func u03HistoryEvidence(t *testing.T, phase, rows string) {
	t.Helper()
	if dir := os.Getenv("MS_ONCALL_U03_EVIDENCE"); dir != "" {
		f, err := os.CreateTemp(dir, strings.ReplaceAll(t.Name(), "/", "-")+"-"+phase+"-*.json")
		require.NoError(t, err)
		_, err = f.WriteString(rows + "\n")
		require.NoError(t, err)
		require.NoError(t, f.Close())
		t.Log("full immutable audit projection:", f.Name())
	}
}

func TestPostgresScheduleTargetUpdate306FreshForwardCompatibility(t *testing.T) {
	for _, start := range []int{0, 305} {
		t.Run(fmt.Sprint(start), func(t *testing.T) {
			if start == 0 {
				// Retain the uninterrupted fresh install as well as the bounded install.
				checkScheduleTargetMigration(t, 0, true)
			}
			checkScheduleTargetMigration(t, start, false)
		})
	}
}

func checkScheduleTargetMigration(t *testing.T, start int, fresh bool) {
	t.Helper()
	const epTable = "escalation_policy_delete_audit_events"
	const srTable = "schedule_rotation_delete_audit_events"
	name, database := newPostgresTestDatabaseDetails(t, postgresIntegration(t))
	db, err := database.OpenDB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	u03NativeIdentity(t, db, name)
	ep := sd5SchemaEvent()
	updates := []epaudit.Event{ep305Event(epaudit.PolicyUpdate), ep305Event(epaudit.StepUpdate)}
	s, r := sd6SchemaEvent(sraudit.Schedule), sd6SchemaEvent(sraudit.Rotation)
	seed := func() {
		ep305Append(t, t.Context(), db, ep)
		for _, e := range updates {
			ep305Append(t, t.Context(), db, e)
		}
		u03SchemaAppend(t, db, s)
		u03SchemaAppend(t, db, r)
	}
	m := Connector(database.Connect)
	c := forwardObserver(t, m)
	checkAccess := func() {
		t.Helper()
		checkForward(t, c, `SELECT NOT EXISTS (
   SELECT FROM pg_class r, aclexplode(coalesce(r.relacl,acldefault('r',r.relowner))) a
    WHERE r.oid IN ('escalation_policy_delete_audit_events'::regclass,'schedule_rotation_delete_audit_events'::regclass)
    AND a.grantee=0) AND NOT EXISTS (
   SELECT FROM pg_proc p, aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE p.oid='schedule_target_update_delete_effects_valid(jsonb,uuid,uuid)'::regprocedure AND a.grantee=0)`)
	}
	if fresh {
		advanceAuditMigration(t, database, 0, len(Names()))
		seed()
	} else {
		position := 306
		if start == 305 {
			position = start
		}
		advanceAuditMigration(t, database, 0, position)
		seed()
		// Build the expected projection from the five original rows only.
		before := u03HistoryRows(t, db)
		wantEP := readAudit314(t, c, epTable, true, true)
		wantSR := readAudit314(t, c, srTable, true, true)
		require.Len(t, wantEP.values, 3)
		require.Len(t, wantSR.values, 2)
		if start == 305 {
			u03HistoryEvidence(t, "before306", before)
			advanceAuditMigration(t, database, 305, 306)
			after := u03HistoryRows(t, db)
			u03HistoryEvidence(t, "after306", after)
			require.Equal(t, before, after, "306 must preserve complete v1/U01/U02 rows")
		}
		checkAccess()
		// Exercise U03 at its first legal prefix, leaving just the five
		// historical rows for the subsequent upgrade.
		trial := userPhaseATx(t, t.Context(), db)
		u03 := u03SchemaEvent()
		require.NoError(t, sraudit.Append(t.Context(), trial, u03))
		require.NoError(t, sraudit.Append(t.Context(), trial, u03))
		var persisted bool
		require.NoError(t, trial.QueryRowContext(t.Context(), `SELECT root_id=$2 AND operation='updateScheduleTarget'
    AND target_organization_id=$3 AND jsonb_array_length(effects)=1
    FROM schedule_rotation_delete_audit_events WHERE event_id=$1`, u03.EventID, u03.RootID, u03.TargetOrganizationID).Scan(&persisted))
		require.True(t, persisted)
		require.NoError(t, trial.Rollback())
		seed()
		require.Equal(t, before, u03HistoryRows(t, db))
		require.True(t, wantEP.matches(readAudit314(t, c, epTable, true, true)))
		require.True(t, wantSR.matches(readAudit314(t, c, srTable, true, true)))
		advanceAuditMigration(t, database, 306, len(Names()))
		require.True(t, wantEP.matches(readAudit314(t, c, epTable, false, true)))
		require.True(t, wantSR.matches(readAudit314(t, c, srTable, false, true)))
	}
	checkAccess()
	historical := u03HistoryRows(t, db)
	seed() // exact historical replays remain idempotent
	require.Equal(t, historical, u03HistoryRows(t, db))
	checkForward(t, c, `SELECT count(*)=3 AND bool_and(represented_human_id IS NULL) FROM escalation_policy_delete_audit_events`)
	checkForward(t, c, `SELECT count(*)=2 AND bool_and(represented_human_id IS NULL) FROM schedule_rotation_delete_audit_events`)
	checkEP := func(e epaudit.Event) {
		t.Helper()
		effects, err := json.Marshal(e.Canonical().Effects)
		require.NoError(t, err)
		checkForward(t, c, `SELECT schema_version=$2 AND operation=$3 AND root_type=$4 AND root_id=$5 AND target_organization_id=$6
   AND effects=$8::jsonb AND parent_policy_id IS NOT DISTINCT FROM nullif($7::uuid,'00000000-0000-0000-0000-000000000000')
   AND actor_kind='internal_system' AND actor_id IS NULL AND represented_human_id IS NULL
   AND authority_source='trusted_internal_system' AND authority_role='internal_system' AND outcome='committed'
   FROM escalation_policy_delete_audit_events WHERE event_id=$1`, e.EventID, e.SchemaVersion, e.Canonical().Operation, e.RootType(), e.RootID, e.TargetOrganizationID, e.ParentPolicyID, effects)
	}
	checkSR := func(e sraudit.Event) {
		t.Helper()
		effects, err := json.Marshal(e.Canonical().Effects)
		require.NoError(t, err)
		checkForward(t, c, `SELECT schema_version=$2 AND operation=$3 AND root_type=$4 AND root_id=$5 AND target_organization_id=$6
   AND actor_kind='internal_system' AND actor_id IS NULL AND represented_human_id IS NULL
   AND authority_source='trusted_internal_system' AND authority_role='internal_system' AND outcome='committed' AND effects=$7::jsonb
   FROM schedule_rotation_delete_audit_events WHERE event_id=$1`, e.EventID, e.SchemaVersion, e.Operation, e.RootType, e.RootID, e.TargetOrganizationID, effects)
	}
	checkEP(ep)
	for _, e := range updates {
		checkEP(e)
	}
	checkSR(s)
	checkSR(r)
	// New writes by every old writer after 306, independently of replay.
	for _, e := range append(updates, ep) {
		e.EventID, e.AttemptID = uuid.New(), uuid.New()
		ep305Append(t, t.Context(), db, e)
		checkEP(e)
	}
	for _, e := range []sraudit.Event{s, r} {
		e.EventID, e.AttemptID = uuid.New(), uuid.New()
		u03SchemaAppend(t, db, e)
		checkSR(e)
	}
	e := u03SchemaEvent()
	u03SchemaAppend(t, db, e)
	checkSR(e)
	committed := u03HistoryRows(t, db)
	u03SchemaAppend(t, db, e)
	var count int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM schedule_rotation_delete_audit_events WHERE event_id=$1`, e.EventID).Scan(&count))
	require.Equal(t, 1, count)
	changed := e
	changed.RequestID = uuid.New()
	tx := userPhaseATx(t, t.Context(), db)
	require.ErrorIs(t, sraudit.Append(t.Context(), tx, changed), sraudit.ErrConflict)
	require.NoError(t, tx.Rollback())
	for _, table := range []string{"schedule_rotation_delete_audit_events", "escalation_policy_delete_audit_events"} {
		for _, statement := range []string{"UPDATE " + table + " SET outcome=outcome", "DELETE FROM " + table, "TRUNCATE " + table} {
			_, err := db.ExecContext(t.Context(), statement)
			var pg *pgconn.PgError
			require.ErrorAs(t, err, &pg)
			require.Equal(t, "55000", pg.Code)
		}
	}
	requireAdvance(t, t.Context(), m, "", 0)
	checkForward(t, c, `SELECT count(*)=6 FROM escalation_policy_delete_audit_events`)
	checkForward(t, c, `SELECT count(*)=5 FROM schedule_rotation_delete_audit_events`)
	require.Equal(t, committed, u03HistoryRows(t, db))
	t.Logf("fresh=%t start=%d: five historical writers, five new writes, U03, authority, replay, conflict rollback and append-only verified", fresh, start)
}

func u03ClosedSQL(t *testing.T, ctx context.Context, db *sql.DB, e sraudit.Event, change func(map[string]any)) error {
	t.Helper()
	var raw []byte
	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_jsonb(e) FROM schedule_rotation_delete_audit_events e WHERE event_id=$1`, e.EventID).Scan(&raw))
	var row map[string]any
	require.NoError(t, json.Unmarshal(raw, &row))
	row["event_id"], row["attempt_id"] = uuid.NewString(), uuid.NewString()
	change(row)
	raw, err := json.Marshal(row)
	require.NoError(t, err)
	// jsonb_populate_record maps a JSON null field to SQL NULL. Preserve the
	// original JSONB-null before_state instead of accidentally testing NOT NULL.
	_, err = db.ExecContext(ctx, `INSERT INTO schedule_rotation_delete_audit_events SELECT (jsonb_populate_record((SELECT e FROM schedule_rotation_delete_audit_events e WHERE event_id=$2),$1::jsonb-'before_state')).*`, string(raw), e.EventID)
	return err
}

func TestPostgresScheduleTargetUpdate306ClosedValidator(t *testing.T) {
	name, database := newPostgresTestDatabaseDetails(t, postgresIntegration(t))
	db, err := database.OpenDB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	u03NativeIdentity(t, db, name)
	_, err = Connector(database.Connect).Up(t.Context(), "")
	require.NoError(t, err)
	e := u03SchemaEvent()
	u03SchemaAppend(t, db, e)
	for _, mode := range []string{"correct", "rotation", "wrong_root", "wrong_org", "wrong_parent", "wrong_target", "duplicate_rule", "duplicate_effect", "empty_success", "extra_key", "extra_detail", "root_cause", "effect_cause", "failed_effects", "failure_empty"} {
		t.Run(mode, func(t *testing.T) {
			err := u03ClosedSQL(t, t.Context(), db, e, func(row map[string]any) {
				fs := row["effects"].([]any)
				f := fs[0].(map[string]any)
				d := f["rule_deletion"].(map[string]any)
				switch mode {
				case "rotation":
					d["target_kind"] = "rotation"
				case "wrong_root":
					f["root_id"] = uuid.NewString()
				case "wrong_org":
					f["target_organization_id"] = uuid.NewString()
				case "wrong_parent":
					d["schedule_id"] = uuid.NewString()
				case "wrong_target", "duplicate_rule", "duplicate_effect":
					b, err := json.Marshal(f)
					require.NoError(t, err)
					var other map[string]any
					require.NoError(t, json.Unmarshal(b, &other))
					if mode != "duplicate_effect" {
						other["effect_id"] = uuid.NewString()
					}
					if mode != "duplicate_rule" {
						other["resource_uuid"] = uuid.NewString()
					}
					if mode == "wrong_target" {
						other["rule_deletion"].(map[string]any)["target_id"] = uuid.NewString()
					}
					row["effects"] = append(fs, other)
				case "empty_success":
					row["effects"] = []any{}
				case "extra_key":
					f["extra"] = "SYNTHETIC_PRIVATE"
				case "extra_detail":
					d["extra"] = "SYNTHETIC_PRIVATE"
				case "root_cause":
					row["cause"] = "explicit_target"
				case "effect_cause":
					f["cause"] = "schedule_delete"
				case "failed_effects", "failure_empty":
					row["record_kind"], row["outcome"], row["reason_code"] = "attempt_observation", "tx_failed", "write_failed"
					row["cause"], row["provenance"], row["deletion_mechanism"] = nil, nil, nil
					if mode == "failure_empty" {
						row["effects"] = []any{}
					}
				}
			})
			if mode == "correct" || mode == "rotation" || mode == "failure_empty" {
				require.NoError(t, err)
			} else {
				var pg *pgconn.PgError
				require.ErrorAs(t, err, &pg)
				require.Equal(t, "23514", pg.Code)
			}
		})
	}
}

func TestPostgresScheduleTargetUpdate306CapacityRollback(t *testing.T) {
	name, database := newPostgresTestDatabaseDetails(t, postgresIntegration(t))
	db, err := database.OpenDB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	u03NativeIdentity(t, db, name)
	_, err = Connector(database.Connect).Up(t.Context(), "")
	require.NoError(t, err)
	e := u03CapacityEvent(210)
	require.NoError(t, e.Validate())
	u03SchemaAppend(t, db, e)
	e = u03OversizedCapacityEvent(t)
	require.ErrorIs(t, e.Validate(), sraudit.ErrCapacity, "exact JSONB budget rejects this compact-fitting event")
	raw, err := json.Marshal(e.Canonical().Effects)
	require.NoError(t, err)
	var sqlBytes int
	var valid bool
	require.NoError(t, db.QueryRow(`SELECT octet_length($1::jsonb::text),schedule_target_update_delete_effects_valid($1::jsonb,$2,$3)`, string(raw), e.RootID, e.TargetOrganizationID).Scan(&sqlBytes, &valid))
	require.Greater(t, sqlBytes, sraudit.MaxJSONBytes)
	require.Equal(t, len(raw)+27*len(e.Effects)-1, sqlBytes)
	require.False(t, valid)
	// Go rejection leaves the transaction usable; its owner still rolls back
	// the business deletion. The separate SQL test exercises native rejection.
	fixture := newBoundedFixture(t, t.Context(), db)
	ruleID := uuid.New()
	_, err = db.Exec(`INSERT INTO schedule_rules(id,schedule_id,tgt_user_id) VALUES($1,$2,$3)`, ruleID, fixture.schedule, fixture.user)
	require.NoError(t, err)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`DELETE FROM schedule_rules WHERE id=$1`, ruleID)
	require.NoError(t, err)
	err = sraudit.Append(t.Context(), tx, e)
	require.ErrorIs(t, err, sraudit.ErrCapacity)
	require.NotErrorIs(t, err, sraudit.ErrUnavailable)
	var usable int
	require.NoError(t, tx.QueryRowContext(t.Context(), `SELECT 1`).Scan(&usable))
	require.Equal(t, 1, usable, "Go preflight did not abort the database transaction")
	require.NoError(t, tx.Rollback())
	var rules, witnesses int
	require.NoError(t, db.QueryRow(`SELECT (SELECT count(*) FROM schedule_rules WHERE id=$1),(SELECT count(*) FROM schedule_rotation_delete_audit_events WHERE event_id=$2)`, ruleID, e.EventID).Scan(&rules, &witnesses))
	require.Equal(t, 1, rules)
	require.Zero(t, witnesses)
	t.Logf("normal210 PASS; effects=%d Go compact bytes=%d SQL JSONB-text bytes=%d; Validate/Append ErrCapacity, usable transaction, owner rollback, restored rule=1, witness=0 PASS", len(e.Effects), e.JSONBytes(), sqlBytes)
	e = u03CapacityEvent(sraudit.MaxEffects + 1)
	require.ErrorIs(t, e.Validate(), sraudit.ErrCapacity)
}
