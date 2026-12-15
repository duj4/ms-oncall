package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	epaudit "github.com/target/goalert/escalation/deleteaudit"
)

func ep305Event(operation string) epaudit.Event {
	e := sd5SchemaEvent()
	e.SchemaVersion, e.EffectsVersion, e.Operation = 2, 2, operation
	e.Reason, e.Cause = "children_deleted", "update_induced"
	step := sd5SchemaEffect(e, 0)
	step.Provenance, step.DeletionMechanism, step.Cause = "EXPLICIT", "explicit_sql", "update_induced"
	parent := *step.ResourceUUID
	if operation == epaudit.StepUpdate {
		e.ParentPolicyID = uuid.New()
		parent = e.RootID
	} else {
		e.Effects = append(e.Effects, step)
	}
	id, target := uuid.New(), uuid.New()
	action := epaudit.Effect{EffectID: uuid.New(), ResourceType: epaudit.Action, RootID: e.RootID, TargetOrganizationID: e.TargetOrganizationID,
		ResourceUUID: &id, ParentStepID: &parent, Relation: "escalation_policy.step.action", Change: "deleted", TargetKind: "notification_channel", TargetID: &target,
		Provenance: "EXPLICIT", DeletionMechanism: "explicit_sql", Cause: "update_induced"}
	if operation == epaudit.PolicyUpdate {
		action.Provenance, action.DeletionMechanism, action.Cause = "CASCADE", "fk_cascade", "step_delete"
	}
	e.Effects = append(e.Effects, action)
	return e
}

func ep305Append(t *testing.T, ctx context.Context, db *sql.DB, e epaudit.Event) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, epaudit.Append(ctx, tx, e))
	require.NoError(t, tx.Commit())
}

func epAuditRow(t *testing.T, ctx context.Context, db *sql.DB, id uuid.UUID) string {
	t.Helper()
	var raw string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_jsonb(e)::text FROM escalation_policy_delete_audit_events e WHERE event_id=$1`, id).Scan(&raw))
	return raw
}

// Check the applied prefix against the full canonical history, including
// both ledgers. Only the unbounded request should reach the current tail.
func advanceAuditMigration(t *testing.T, database *pgtest.Database, from, to int) {
	t.Helper()
	ctx := t.Context()
	m := Connector(database.Connect)
	h, err := loadEmbeddedHistory()
	require.NoError(t, err)
	target := h.entries[to-1].Name
	if to == len(h.entries) {
		target = ""
	}
	requireAdvance(t, ctx, m, target, to-from)
	requireAdvance(t, ctx, m, target, 0)
	c, err := database.Connect(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	applied, err := loadAppliedHistory(ctx, c, h)
	require.NoError(t, err)
	require.Equal(t, to, resolvedAppliedCount(applied))
	checkForward(t, c, `SELECT count(*)=$1 AND max(p.canonical_position)=$1 AND bool_and(g.applied_at=p.applied_at)
        FROM ms_oncall_migration_provenance p JOIN gorp_migrations g ON g.id=p.migration_id`, to)
	if target == "" {
		require.NoError(t, m.VerifyAll(ctx))
		require.NoError(t, m.VerifyIsLatest(ctx))
		require.Len(t, assertDeterministicProvenanceState(t, ctx, database, h), to)
	}
	t.Logf("canonical history %d -> %d, %d steps, repeat 0, both ledgers verified", from, to, to-from)
}

func TestPostgresEPUpdateDeleteAudit305InstallUpgradeAndCompatibility(t *testing.T) {
	for _, start := range []int{0, 304} {
		t.Run(fmt.Sprint(start), func(t *testing.T) {
			ctx := t.Context()
			name, database := newPostgresTestDatabaseDetails(t, postgresIntegration(t))
			db, err := database.OpenDB()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			var current string
			var socketOnly bool
			require.NoError(t, db.QueryRowContext(ctx, `SELECT current_database(),inet_server_addr() IS NULL AND current_setting('listen_addresses') = ''`).Scan(&current, &socketOnly))
			require.Equal(t, name, current)
			require.True(t, socketOnly)
			m := Connector(database.Connect)
			c := forwardObserver(t, m)
			old := sd5SchemaEvent()
			var before string
			if start == 304 {
				advanceAuditMigration(t, database, 0, 304)
				ep305Append(t, ctx, db, old)
				require.NoError(t, db.QueryRowContext(ctx, `SELECT (to_jsonb(e)||'{"parent_policy_id":null}'::jsonb)::text
                    FROM escalation_policy_delete_audit_events e WHERE event_id=$1`, old.EventID).Scan(&before))
			}
			advanceAuditMigration(t, database, start, 305)
			if start == 304 {
				require.Equal(t, before, epAuditRow(t, ctx, db, old.EventID), "305 must preserve every old v1 field")
			} else {
				ep305Append(t, ctx, db, old)
				before = epAuditRow(t, ctx, db, old.EventID)
			}
			ep305Append(t, ctx, db, old)
			require.Equal(t, before, epAuditRow(t, ctx, db, old.EventID))
			checkForward(t, c, `SELECT schema_version=1 AND operation='escalation_policy.delete' AND parent_policy_id IS NULL
                AND root_id=$2 AND target_organization_id=$3 AND outcome='committed'
                FROM escalation_policy_delete_audit_events WHERE event_id=$1`, old.EventID, old.RootID, old.TargetOrganizationID)
			updates := []epaudit.Event{ep305Event(epaudit.PolicyUpdate), ep305Event(epaudit.StepUpdate)}
			for _, e := range updates {
				require.NoError(t, e.Validate())
				ep305Append(t, ctx, db, e)
				raw := epAuditRow(t, ctx, db, e.EventID)
				ep305Append(t, ctx, db, e)
				var count int
				require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM escalation_policy_delete_audit_events WHERE event_id=$1`, e.EventID).Scan(&count))
				require.Equal(t, 1, count)
				changed := e
				changed.Effects = append([]epaudit.Effect{}, e.Effects...)
				target := uuid.New()
				changed.Effects[len(changed.Effects)-1].TargetID = &target
				require.NoError(t, changed.Validate())
				tx := userPhaseATx(t, ctx, db)
				require.ErrorIs(t, epaudit.Append(ctx, tx, changed), epaudit.ErrConflict)
				require.NoError(t, tx.Rollback())
				require.Equal(t, raw, epAuditRow(t, ctx, db, e.EventID))
				ep305ClosedSQL(t, ctx, db, e, raw)
			}
			const table = "escalation_policy_delete_audit_events"
			want := readAudit314(t, c, table, true, true)
			require.Len(t, want.values, 5) // v1, two v2 writers and two valid raw inserts
			for _, statement := range []string{`UPDATE escalation_policy_delete_audit_events SET outcome=outcome`, `DELETE FROM escalation_policy_delete_audit_events`, `TRUNCATE escalation_policy_delete_audit_events`} {
				_, err := db.ExecContext(ctx, statement)
				require.Equal(t, "escalation_policy.delete audit is append-only", requireSQLState(t, err, "55000").Message)
			}
			require.True(t, want.matches(readAudit314(t, c, table, true, true)))
			advanceAuditMigration(t, database, 305, len(Names()))
			require.True(t, want.matches(readAudit314(t, c, table, false, true)))
			for _, e := range append(updates, old) {
				ep305Append(t, ctx, db, e)
			}
			requireAdvance(t, ctx, m, "", 0)
			require.True(t, want.matches(readAudit314(t, c, table, false, true)))
			t.Log("v1 and v2 writes, conflicts, append-only protection and exact tail replay verified")
		})
	}
}

func ep305ClosedSQL(t *testing.T, ctx context.Context, db *sql.DB, original epaudit.Event, raw string) {
	t.Helper()
	for _, mode := range []string{"correct", "wrong_operation", "wrong_root", "missing_policy", "wrong_effect_root", "wrong_target_org", "wrong_parent", "wrong_cause", "duplicate_object", "duplicate_effect_id", "derived_type", "empty_success", "unknown_json_key"} {
		t.Run(original.Operation+"/"+mode, func(t *testing.T) {
			e := original
			e.Effects = nil // do not unmarshal into the original slice
			encoded, err := json.Marshal(original.Effects)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(encoded, &e.Effects)) // independent pointer-bearing projection
			e.EventID, e.AttemptID = uuid.New(), uuid.New()
			switch mode {
			case "wrong_operation":
				e.Operation = "updateScheduleTarget"
			case "wrong_root":
				e.RootID = uuid.Nil
			case "missing_policy":
				if e.Operation == epaudit.StepUpdate {
					e.ParentPolicyID = uuid.Nil
				} else {
					e.ParentPolicyID = uuid.New()
				}
			case "wrong_effect_root":
				e.Effects[0].RootID = uuid.New()
			case "wrong_target_org":
				e.Effects[0].TargetOrganizationID = uuid.New()
			case "wrong_parent":
				id := uuid.New()
				e.Effects[len(e.Effects)-1].ParentStepID = &id
			case "wrong_cause":
				e.Effects[len(e.Effects)-1].Cause = "escalation_policy_delete"
			case "duplicate_object":
				f := e.Effects[0]
				f.EffectID = uuid.New()
				e.Effects = append(e.Effects, f)
			case "duplicate_effect_id":
				f := e.Effects[len(e.Effects)-1]
				id := uuid.New()
				f.ResourceUUID = &id
				e.Effects = append(e.Effects, f)
			case "derived_type":
				e.Effects[0].ResourceType = "ep_step_on_call_users"
			case "empty_success":
				e.Effects = nil
			}
			var row map[string]any
			require.NoError(t, json.Unmarshal([]byte(raw), &row))
			row["event_id"], row["attempt_id"], row["root_id"], row["operation"], row["root_type"] = e.EventID, e.AttemptID, e.RootID, e.Operation, e.RootType()
			row["parent_policy_id"] = nil
			if e.ParentPolicyID != uuid.Nil {
				row["parent_policy_id"] = e.ParentPolicyID
			}
			row["effects"] = e.Canonical().Effects
			if mode == "unknown_json_key" {
				var effects []map[string]any
				require.NoError(t, json.Unmarshal(encoded, &effects))
				effects[0]["destination"] = "SYNTHETIC_PRIVATE"
				row["effects"] = effects
			} else {
				require.Equal(t, mode == "correct", e.Validate() == nil, "Go projection classification")
			}
			payload, err := json.Marshal(row)
			require.NoError(t, err)
			tx := userPhaseATx(t, ctx, db)
			_, err = tx.ExecContext(ctx, `INSERT INTO escalation_policy_delete_audit_events SELECT (jsonb_populate_record(NULL::escalation_policy_delete_audit_events,$1::jsonb)).*`, string(payload))
			if mode == "correct" {
				require.NoError(t, err)
				require.NoError(t, tx.Commit())
				require.JSONEq(t, string(payload), epAuditRow(t, ctx, db, e.EventID))
				t.Log("valid raw event committed")
				return
			}
			pg := requireSQLState(t, err, "23514")
			require.Equal(t, "escalation_policy_delete_audit_events", pg.TableName)
			constraint := "check" // v2 effect validator, including mismatched roots and unsupported operations
			switch mode {
			case "missing_policy":
				constraint = "operation_check"
			case "empty_success":
				constraint = "check3"
			}
			require.Equal(t, pg.TableName+"_"+constraint, pg.ConstraintName)
			require.NoError(t, tx.Rollback())
			require.Equal(t, 0, enforcementCount(t, ctx, db, `SELECT count(*) FROM escalation_policy_delete_audit_events WHERE event_id=$1`, e.EventID))
			require.Equal(t, raw, epAuditRow(t, ctx, db, original.EventID))
		})
	}
}
