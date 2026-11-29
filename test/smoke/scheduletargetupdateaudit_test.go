package smoke

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/assignment"
	ds "github.com/target/goalert/deletionsafety"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	"github.com/target/goalert/internal/updateguard"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/productaudit"
	sraudit "github.com/target/goalert/schedule/deleteaudit"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/timeutil"
)

func u03App(h *harness.Harness) *graphqlapp.App {
	a := sd5App(h)
	a.RuleStore = h.App().ScheduleRuleStore
	a.PreviewSigner = h.App().SessionKeyring
	return a
}

func u03Harness(t *testing.T) *harness.Harness {
	t.Helper()
	if os.Getenv("MS_ONCALL_CORE_MIGRATION_TEST_POSTGRES_ENABLE") != "1" {
		t.Skip("explicit isolated PostgreSQL opt-in required")
	}
	require.NotEmpty(t, os.Getenv("MS_ONCALL_U03_TEST_CLUSTER_MARKER"))
	h := scheduleAuditHarness(t)
	var dir, marker, system, address string
	var tls bool
	require.NoError(t, h.App().DB().QueryRow(`SELECT current_setting('data_directory'),current_setting('cluster_name'),(SELECT system_identifier::text FROM pg_control_system()),host(inet_server_addr()),(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())`).Scan(&dir, &marker, &system, &address, &tls))
	require.Equal(t, os.Getenv("MS_ONCALL_U03_TEST_DATA_DIRECTORY"), dir)
	require.Equal(t, os.Getenv("MS_ONCALL_U03_TEST_CLUSTER_MARKER"), marker)
	require.Equal(t, os.Getenv("MS_ONCALL_U03_TEST_SYSTEM_ID"), system)
	require.Equal(t, "127.0.0.1", address)
	require.Equal(t, "verify-full", os.Getenv("PGSSLMODE"))
	require.True(t, tls)
	u03CaptureDeletes(t, h)
	return h
}

func u03BusinessHarness(t *testing.T) *harness.Harness {
	t.Helper()
	h := scheduleAuditHarness(t)
	u03CaptureDeletes(t, h)
	return h
}

func u03CaptureDeletes(t *testing.T, h *harness.Harness) {
	t.Helper()
	// Independent transactional record of actual deleted rows, including scope.
	_, err := h.App().DB().Exec(`CREATE TABLE u03_actual_deleted AS SELECT id,schedule_id,tgt_user_id,tgt_rotation_id FROM schedule_rules WHERE false;
CREATE FUNCTION u03_capture_deleted() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN INSERT INTO u03_actual_deleted VALUES(OLD.id,OLD.schedule_id,OLD.tgt_user_id,OLD.tgt_rotation_id); RETURN OLD; END$$;
CREATE TRIGGER u03_capture_deleted AFTER DELETE ON schedule_rules FOR EACH ROW EXECUTE FUNCTION u03_capture_deleted()`)
	require.NoError(t, err)
}

func u03Target(t *testing.T, h *harness.Harness, kind string) assignment.RawTarget {
	t.Helper()
	if kind == "rotation" {
		return assignment.RawTarget{Type: assignment.TargetTypeRotation, ID: sd6Root(t, h, sraudit.Rotation, harness.SmokeOrganizationID)}
	}
	return assignment.RawTarget{Type: assignment.TargetTypeUser, ID: h.UUID("user-a")}
}

func u03Rule(t *testing.T, h *harness.Harness, sched string, target assignment.RawTarget, age int) string {
	t.Helper()
	id := uuid.NewString()
	u03InsertRule(t, h, id, sched, target, age)
	return id
}

func u03InsertRule(t *testing.T, h *harness.Harness, id, sched string, target assignment.RawTarget, age int) {
	t.Helper()
	column := "tgt_user_id"
	if target.Type == assignment.TargetTypeRotation {
		column = "tgt_rotation_id"
	}
	_, err := h.App().DB().Exec(`INSERT INTO schedule_rules(id,schedule_id,`+column+`,created_at) VALUES($1,$2,$3,'2020-01-01'::timestamptz+$4*'1 second'::interval)`, id, sched, target.ID, age)
	require.NoError(t, err)
}

func u03IDs(t *testing.T, h *harness.Harness, table string) []string {
	t.Helper()
	rows, err := h.App().DB().Query(`SELECT id::text FROM ` + table + ` ORDER BY id`)
	require.NoError(t, err)
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		out = append(out, id)
	}
	require.NoError(t, rows.Err())
	return out
}

func u03Count(t *testing.T, h *harness.Harness) int {
	t.Helper()
	var n int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM schedule_rotation_delete_audit_events WHERE operation='updateScheduleTarget' AND record_kind='success_witness'`).Scan(&n))
	return n
}

func u03AssertEffects(t *testing.T, h *harness.Harness, root string, target assignment.RawTarget, want []string) {
	t.Helper()
	u03AssertScopedEffects(t, h, root, harness.SmokeOrganizationID, target, want)
}

func u03AssertScopedEffects(t *testing.T, h *harness.Harness, root, org string, target assignment.RawTarget, want []string) {
	t.Helper()
	kind := u03TargetKind(t, target)
	var raw []byte
	var schema, version int
	var typ, actualOrg, outcome, reason, mechanism, cause string
	require.NoError(t, h.App().DB().QueryRow(`SELECT effects,schema_version,effects_version,root_type,target_organization_id,outcome,reason_code,deletion_mechanism,cause FROM schedule_rotation_delete_audit_events WHERE operation='updateScheduleTarget' AND root_id=$1 AND record_kind='success_witness'`, root).Scan(&raw, &schema, &version, &typ, &actualOrg, &outcome, &reason, &mechanism, &cause))
	require.Equal(t, 2, schema)
	require.Equal(t, 2, version)
	require.Equal(t, "schedule", typ)
	require.Equal(t, org, actualOrg)
	require.Equal(t, "committed", outcome)
	require.Equal(t, "children_deleted", reason)
	require.Equal(t, "explicit_sql", mechanism)
	require.Equal(t, "update_induced", cause)
	var effects []sraudit.Effect
	require.NoError(t, json.Unmarshal(raw, &effects))
	got := []string{}
	for _, f := range effects {
		require.Equal(t, sraudit.Rule, f.ResourceType)
		require.Equal(t, "deleted", f.Change)
		require.Equal(t, root, f.RootID.String())
		require.Equal(t, org, f.TargetOrganizationID.String())
		require.NotNil(t, f.RuleDeletion)
		require.Equal(t, root, f.RuleDeletion.ScheduleID.String())
		require.Equal(t, target.ID, f.RuleDeletion.TargetID.String())
		require.Equal(t, kind, f.RuleDeletion.TargetKind)
		require.Equal(t, "EXPLICIT", f.Provenance)
		require.Equal(t, "explicit_sql", f.DeletionMechanism)
		require.Equal(t, "update_induced", f.Cause)
		got = append(got, f.ResourceUUID.String())
	}
	require.ElementsMatch(t, want, got)
	require.ElementsMatch(t, u03IDs(t, h, "u03_actual_deleted"), got, "independent AFTER DELETE rows must exactly equal persistent witness effects")
	var scoped int
	require.NoError(t, h.App().DB().QueryRow(`SELECT count(*) FROM u03_actual_deleted
		WHERE schedule_id=$1 AND (($2='user' AND tgt_user_id=$3) OR ($2='rotation' AND tgt_rotation_id=$3))`,
		root, kind, target.ID).Scan(&scoped))
	require.Equal(t, len(want), scoped, "independent deletion scope")
	t.Logf("actual PostgreSQL deleted UUIDs=%v; persistent audit effects=%v", want, got)
}

func u03TargetKind(t *testing.T, target assignment.RawTarget) string {
	t.Helper()
	kind, err := target.Type.MarshalText()
	require.NoError(t, err)
	return string(kind)
}

func u03AssertTargetExists(t *testing.T, h *harness.Harness, target assignment.RawTarget) {
	t.Helper()
	table := "users"
	if target.Type == assignment.TargetTypeRotation {
		table = "rotations"
	}
	require.Equal(t, 1, serviceManagementCount(t, h, table, target.ID))
}

func u03AssertPreview(t *testing.T, preview *graphql2.UpdateDeletionPreview, root string, deleted []string) {
	t.Helper()
	require.Equal(t, graphql2.DeletionOperationUpdateScheduleTarget, preview.Operation)
	require.Equal(t, root, preview.Root.ID)
	require.True(t, preview.RequiresConfirmation)
	ids := make([]string, 0, len(preview.Removed))
	for _, resource := range preview.Removed {
		ids = append(ids, resource.ID)
	}
	require.ElementsMatch(t, deleted, ids)
}

type u03ProductAuditRow struct {
	operation                          productaudit.Operation
	target, parent, org, kind, outcome string
	request, attempt                   uuid.UUID
}

func u03ProductAuditRows(t *testing.T, h *harness.Harness) []u03ProductAuditRow {
	t.Helper()
	rows, err := h.App().DB().QueryContext(t.Context(), `SELECT operation,target_id,parent_id,target_organization_id,
		coalesce(related_type,''),outcome,request_id,attempt_id FROM product_audit_events
		WHERE operation IN ('schedule_rule.update','schedule_rule.create','schedule_target.update')`)
	require.NoError(t, err)
	defer rows.Close()
	var result []u03ProductAuditRow
	for rows.Next() {
		var a u03ProductAuditRow
		require.NoError(t, rows.Scan(&a.operation, &a.target, &a.parent, &a.org, &a.kind, &a.outcome, &a.request, &a.attempt))
		result = append(result, a)
	}
	require.NoError(t, rows.Err())
	return result
}

func u03AssertProductAudit(t *testing.T, h *harness.Harness, root string, target assignment.RawTarget, before, after []string) {
	t.Helper()
	want := map[productaudit.Operation][]string{}
	for _, id := range after {
		op := productaudit.ScheduleRuleCreate
		if slices.Contains(before, id) {
			op = productaudit.ScheduleRuleUpdate
		}
		want[op] = append(want[op], id)
	}
	if len(after) > 0 && len(after) >= len(before) {
		want[productaudit.ScheduleTargetUpdate] = []string{target.ID}
	}
	rows := u03ProductAuditRows(t, h)
	got := map[productaudit.Operation][]string{}
	for _, a := range rows {
		require.Equal(t, root, a.parent)
		require.Equal(t, harness.SmokeOrganizationID, a.org)
		require.Equal(t, "committed", a.outcome)
		require.NotEqual(t, uuid.Nil, a.request)
		require.NotEqual(t, uuid.Nil, a.attempt)
		require.Equal(t, rows[0].request, a.request)
		require.Equal(t, rows[0].attempt, a.attempt)
		if a.operation == productaudit.ScheduleTargetUpdate {
			require.Equal(t, u03TargetKind(t, target), a.kind)
		}
		got[a.operation] = append(got[a.operation], a.target)
	}
	require.Len(t, got, len(want))
	for op, ids := range want {
		require.ElementsMatch(t, ids, got[op], string(op))
	}
	if len(rows) > 0 && len(after) < len(before) {
		var request, attempt uuid.UUID
		require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `SELECT request_id,attempt_id
			FROM schedule_rotation_delete_audit_events WHERE operation='updateScheduleTarget' AND record_kind='success_witness'`).Scan(&request, &attempt))
		require.Equal(t, rows[0].request, request)
		require.Equal(t, rows[0].attempt, attempt)
	}
	t.Logf("committed relationship audit targets by operation=%v", got)
}

func TestScheduleTargetUpdateNativeRuleMatrix(t *testing.T) {
	u03RuleMatrix(t, u03Harness)
}

func TestScheduleTargetUpdateBusinessRuleMatrix(t *testing.T) {
	u03RuleMatrix(t, u03BusinessHarness)
}

func u03RuleMatrix(t *testing.T, newHarness func(*testing.T) *harness.Harness) {
	t.Helper()
	for _, kind := range []string{"user", "rotation"} {
		for _, tc := range []struct {
			name         string
			old, desired int
			changed      bool
		}{
			{"nil_empty_noop", 0, 0, false}, {"same", 3, 3, false}, {"same_count_time_changed", 3, 3, true},
			{"add_only", 1, 3, false}, {"delete_one_input_ids_ignored", 3, 2, false}, {"delete_multiple", 4, 1, false}, {"clear", 3, 0, false},
			{"created_at_tie_id_order", 3, 2, false}, {"nil_existing_legacy_clear", 3, 0, false},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				h := newHarness(t)
				ikSetAuthority(t, h, "ORG_ADMIN", true)
				root, other := h.UUID("schedule-a"), h.UUID("schedule-c")
				target := u03Target(t, h, kind)
				before := make([]string, tc.old)
				for i := range tc.old {
					before[i] = uuid.NewString()
				}
				if tc.name == "created_at_tie_id_order" {
					slices.Sort(before)
					// Deliberately insert against the required UUID ordering.
					for _, id := range slices.Backward(before) {
						u03InsertRule(t, h, id, root, target, 0)
					}
				} else {
					for i, id := range before {
						u03InsertRule(t, h, id, root, target, i)
					}
				}
				otherTarget := u03Target(t, h, "rotation")
				untouched := []string{u03Rule(t, h, root, otherTarget, 0), u03Rule(t, h, other, target, 0)}
				untouchedBefore := u03OtherRules(t, h, untouched)
				inputs := make([]graphql2.ScheduleRuleInput, tc.desired)
				for i := range inputs {
					fake := uuid.NewString()
					inputs[i].ID = &fake // IDs are deliberately unrelated to the positional tail.
					if tc.changed {
						start := timeutil.Clock(8 * time.Hour)
						inputs[i].Start = &start
					}
				}
				if tc.name == "nil_empty_noop" || tc.name == "nil_existing_legacy_clear" {
					inputs = nil
				}
				app := u03App(h)
				ctx := servicePlatformAdminContext(t, h)
				input := graphql2.ScheduleTargetInput{ScheduleID: &root, Target: &target, Rules: inputs}
				if tc.old > tc.desired {
					preview, err := app.Query().PreviewUpdateScheduleTarget(ctx, input)
					input.Confirmation = euConfirmation(t, preview, err)
					u03AssertPreview(t, preview, root, before[tc.desired:])
				}
				ok, err := app.Mutation().UpdateScheduleTarget(ctx, input)
				require.NoError(t, err)
				require.True(t, ok)
				if tc.name == "nil_empty_noop" {
					input.Rules = []graphql2.ScheduleRuleInput{}
					ok, err := app.Mutation().UpdateScheduleTarget(ctx, input)
					require.NoError(t, err)
					require.True(t, ok)
				}
				after, err := app.RuleStore.FindByTargetTx(sd3System(), nil, root, target)
				require.NoError(t, err)
				require.Len(t, after, tc.desired)
				afterIDs := make([]string, 0, len(after))
				for i, r := range after {
					afterIDs = append(afterIDs, r.ID)
					if i < len(before) {
						require.Equal(t, before[i], r.ID, "created_at,id positional update preserves the first N real UUIDs")
					} else {
						require.NotEqual(t, uuid.Nil, uuid.MustParse(r.ID))
						require.NotEqual(t, *inputs[i].ID, r.ID)
					}
					if tc.changed {
						require.Equal(t, timeutil.Clock(8*time.Hour), r.Start)
					} else {
						require.Zero(t, r.Start)
					}
				}
				require.ElementsMatch(t, append(slices.Clone(untouched), afterIDs...), u03IDs(t, h, "schedule_rules"))
				require.Equal(t, untouchedBefore, u03OtherRules(t, h, untouched))
				if tc.old > tc.desired {
					require.Equal(t, 1, u03Count(t, h))
					u03AssertEffects(t, h, root, target, before[tc.desired:])
				} else {
					require.Zero(t, u03Count(t, h))
					require.Empty(t, u03IDs(t, h, "u03_actual_deleted"))
				}
				u03AssertProductAudit(t, h, root, target, before, afterIDs)
				for _, id := range []string{root, other} {
					require.Equal(t, 1, serviceManagementCount(t, h, "schedules", id))
				}
				u03AssertTargetExists(t, h, target)
				u03AssertTargetExists(t, h, otherTarget)
				t.Logf("ordered rules before=%v retained_or_created=%v unrelated=%v", before, afterIDs, untouched)
			})
		}
	}
}

func u03OtherRules(t *testing.T, h *harness.Harness, ids []string) string {
	t.Helper()
	var rows string
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id)::text
		FROM schedule_rules r WHERE id IN ($1,$2)`, ids[0], ids[1]).Scan(&rows))
	return rows
}

func TestScheduleTargetUpdateNativeReceiptScopeAndZero(t *testing.T) {
	u03ReceiptScopeAndZero(t, u03Harness(t))
}

func TestScheduleTargetUpdateBusinessReceiptScopeAndZero(t *testing.T) {
	h := u03BusinessHarness(t)
	u03AssertMigrationIdentity(t, h)
	u03ReceiptScopeAndZero(t, h)
}

func u03AssertMigrationIdentity(t *testing.T, h *harness.Harness) {
	t.Helper()
	var database, system, tail string
	var count int
	var tls bool
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `SELECT current_database(),
		(SELECT system_identifier::text FROM pg_control_system()),
		(SELECT count(*) FROM gorp_migrations), (SELECT max(id) FROM gorp_migrations),
		(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())`).Scan(&database, &system, &count, &tail, &tls))
	require.Equal(t, len(migrate.Names()), count)
	require.Equal(t, migrate.LatestID(), tail)

	// Harness migrations and this corroborating connection use the same DB URL.
	conn, err := pgx.Connect(t.Context(), harness.DBURL(database))
	require.True(t, err == nil, "connect by the Harness migration route")
	defer func() { _ = conn.Close(t.Context()) }()
	var migrationSystem, migrationDB string
	err = conn.QueryRow(t.Context(), `SELECT system_identifier::text,current_database() FROM pg_control_system()`).Scan(&migrationSystem, &migrationDB)
	require.True(t, err == nil, "read migration route identity")
	require.True(t, database == migrationDB && system == migrationSystem, "migration route and Application must reach the same database on the same instance")
	t.Logf("fresh migration count=%d tail=%s application_system_sha256=%x migration_route_system_sha256=%x application_tls=%t",
		count, tail, sha256.Sum256([]byte(system)), sha256.Sum256([]byte(migrationSystem)), tls)
}

func u03ReceiptScopeAndZero(t *testing.T, h *harness.Harness) {
	t.Helper()
	root, other := h.UUID("schedule-a"), h.UUID("schedule-c")
	target, different := u03Target(t, h, "user"), u03Target(t, h, "rotation")
	id := u03Rule(t, h, root, target, 0)
	keep := []string{u03Rule(t, h, other, target, 0), u03Rule(t, h, root, different, 0)}
	tx, err := h.App().DB().BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	app, ctx := u03App(h), sd3System()
	_, err = app.ScheduleStore.FindOneForUpdate(ctx, tx, root, nil)
	require.NoError(t, err)
	require.NoError(t, app.RuleStore.LockScheduleRulesTx(ctx, tx, root))
	selector := append(slices.Clone(keep), uuid.NewString(), id)
	_, err = app.RuleStore.DeleteManyReceiptTx(ctx, tx, root, target, selector)
	smokeDeletionCode(t, err, ds.DeletionUnavailable)
	// Bind only the intended row. Out-of-scope selector rows must never
	// reach RETURNING, where the guard would reject their identities.
	ctx, err = updateguard.Bind(ctx, tx, []ds.Resource{{Kind: ds.ResourceScheduleRule, ID: id}})
	require.NoError(t, err)
	receipts, err := app.RuleStore.DeleteManyReceiptTx(ctx, tx, root, target, selector)
	require.NoError(t, err)
	require.Len(t, receipts, 1)
	require.Equal(t, id, receipts[0].ID.String())
	require.Equal(t, root, receipts[0].ScheduleID.String())
	require.Equal(t, "user", receipts[0].TargetKind)
	require.Equal(t, target.ID, receipts[0].TargetID.String())
	var captured string
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT id FROM u03_actual_deleted WHERE schedule_id=$1 AND tgt_user_id=$2`, root, target.ID).Scan(&captured))
	require.Equal(t, id, captured)
	receipts, err = app.RuleStore.DeleteManyReceiptTx(ctx, tx, root, target, []string{id})
	require.NoError(t, err)
	require.Empty(t, receipts, "actual zero rows, despite a nonempty selector")
	require.NoError(t, updateguard.Complete(ctx, tx))
	require.NoError(t, tx.Rollback())
	require.ElementsMatch(t, append(keep, id), u03IDs(t, h, "schedule_rules"))
	require.Empty(t, u03IDs(t, h, "u03_actual_deleted"))
	require.Zero(t, u03Count(t, h))
	require.Empty(t, u03ProductAuditRows(t, h))
	u03AssertTargetExists(t, h, target)
	u03AssertTargetExists(t, h, different)
	t.Logf("guarded DELETE RETURNING=%s scope=%s/%s repeated_receipts=0 rollback_restored=%v", id, root, target.ID, append(keep, id))
}

func TestScheduleTargetUpdateNativeAuditFailureRollbackAndCreation(t *testing.T) {
	u03AuditFailureRollbackAndCreation(t, u03Harness(t))
}

func TestScheduleTargetUpdateBusinessRollback(t *testing.T) {
	t.Run("audit_write_failure", func(t *testing.T) {
		u03AuditFailureRollbackAndCreation(t, u03BusinessHarness(t))
	})
	t.Run("stale_confirmation", func(t *testing.T) {
		h := u03BusinessHarness(t)
		ikSetAuthority(t, h, "ORG_ADMIN", false)
		root, target := h.UUID("schedule-a"), u03Target(t, h, "user")
		first := u03Rule(t, h, root, target, 0)
		removed := u03Rule(t, h, root, target, 1)
		input := u03HTTPInput(t, root, target, `[{start:"08:00"}]`)
		confirmed := u03HTTPConfirm(t, h, input, root, []string{removed})
		_, err := h.App().DB().ExecContext(t.Context(), `UPDATE schedule_rules SET start_time='01:00:00' WHERE id=$1`, removed)
		require.NoError(t, err)
		before := stepOrganizationSnapshot(t, h)
		response := u03HTTPUpdate(t, h, confirmed)
		require.Len(t, response.Errors, 1)
		require.Equal(t, "DELETION_DEPENDENCY_CHANGED", response.Errors[0].Extensions["code"])
		require.Equal(t, before, stepOrganizationSnapshot(t, h))
		require.ElementsMatch(t, []string{first, removed}, u03IDs(t, h, "schedule_rules"))
		u03AssertNoSuccess(t, h)
		u03AssertFailedAttempt(t, h, "validation_failed", "invalid_fields")
		t.Logf("stale confirmation rejected after actual rule change; retained UUIDs=%v", []string{first, removed})
	})
}

func u03AuditFailureRollbackAndCreation(t *testing.T, h *harness.Harness) {
	t.Helper()
	db := h.App().DB()
	root := h.UUID("schedule-a")
	target := u03Target(t, h, "user")
	before := []string{u03Rule(t, h, root, target, 0), u03Rule(t, h, root, target, 1)}
	ikSetAuthority(t, h, "ORG_ADMIN", true)
	input := u03HTTPInput(t, root, target, `[{start:"08:00"}]`)
	confirmed := u03HTTPConfirm(t, h, input, root, before[1:])
	_, err := db.ExecContext(t.Context(), `CREATE FUNCTION u03_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'SYNTHETIC_AUDIT_FAILURE'; END$$;
CREATE TRIGGER u03_fail_audit BEFORE INSERT ON schedule_rotation_delete_audit_events FOR EACH ROW WHEN(NEW.schema_version=2 AND NEW.record_kind='success_witness') EXECUTE FUNCTION u03_fail_audit()`)
	require.NoError(t, err)
	expectLog := h.ExpectBackendError("GraphQL operation failed")
	response := u03HTTPUpdate(t, h, confirmed)
	expectLog()
	require.Len(t, response.Errors, 1)
	require.NotContains(t, response.Errors[0].Message, "SYNTHETIC_AUDIT_FAILURE")
	require.ElementsMatch(t, before, u03IDs(t, h, "schedule_rules"))
	u03AssertNoSuccess(t, h)
	u03AssertFailedAttempt(t, h, "tx_failed", "audit_write_failed")
	var actualStart string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT start_time::text FROM schedule_rules WHERE id=$1`, before[0]).Scan(&actualStart))
	require.Equal(t, "00:00:00", actualStart, "earlier positional UPDATE also rolls back")
	t.Logf("witness insert failed; rule update, rule deletion, capture, and product audit rolled back; retained UUIDs=%v", before)

	// Actual CreateSchedule must not misrepresent initial rules as an Update deletion.
	org := harness.SmokeOrganizationID
	created, err := u03App(h).Mutation().CreateSchedule(servicePlatformAdminContext(t, h), graphql2.CreateScheduleInput{Name: "U03 nested initial rules", TimeZone: "UTC", TargetOrganizationID: &org, Targets: []graphql2.ScheduleTargetInput{{Target: &target, Rules: []graphql2.ScheduleRuleInput{{}, {}}}}})
	require.NoError(t, err)
	var rules, audits int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM schedule_rules WHERE schedule_id=$1),(SELECT count(*) FROM schedule_rotation_delete_audit_events WHERE root_id=$1 AND operation='updateScheduleTarget')`, created.ID).Scan(&rules, &audits))
	require.Equal(t, 2, rules)
	require.Zero(t, audits)
}

func u03AssertNoSuccess(t *testing.T, h *harness.Harness) {
	t.Helper()
	require.Zero(t, u03Count(t, h))
	require.Empty(t, u03IDs(t, h, "u03_actual_deleted"))
	require.Empty(t, u03ProductAuditRows(t, h))
}

func u03AssertFailedAttempt(t *testing.T, h *harness.Harness, outcome, reason string) {
	t.Helper()
	var actualOutcome, actualReason, kind, effects string
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `SELECT outcome,reason_code,record_kind,effects::text
		FROM schedule_rotation_delete_audit_events WHERE operation='updateScheduleTarget'`).Scan(&actualOutcome, &actualReason, &kind, &effects))
	require.Equal(t, outcome, actualOutcome)
	require.Equal(t, reason, actualReason)
	require.Equal(t, "attempt_observation", kind)
	require.JSONEq(t, "[]", effects)
}

func u03HTTPInput(t *testing.T, root string, target assignment.RawTarget, rules string) string {
	t.Helper()
	return fmt.Sprintf(`scheduleID:%q,target:{type:%s,id:%q},rules:%s`, root, u03TargetKind(t, target), target.ID, rules)
}

func u03HTTPPreview(t *testing.T, h *harness.Harness, input string) *stepOrganizationResponse {
	t.Helper()
	return stepOrganizationQuery(t, h, fmt.Sprintf(`query { preview:previewUpdateScheduleTarget(input:{%s}) {
		operation root { id } complete canProceed requiresConfirmation impactVersion removed { id } impacts { edgeID }
	} }`, input))
}

func u03HTTPConfirm(t *testing.T, h *harness.Harness, input, root string, deleted []string) string {
	t.Helper()
	response := u03HTTPPreview(t, h, input)
	require.Empty(t, response.Errors)
	var data struct {
		Preview *graphql2.UpdateDeletionPreview
	}
	require.NoError(t, json.Unmarshal(response.Data, &data))
	confirmation := euConfirmation(t, data.Preview, nil)
	u03AssertPreview(t, data.Preview, root, deleted)
	return fmt.Sprintf(`%s,confirmation:{expectedImpactVersion:%q,acknowledgeImpacts:true}`, input, confirmation.ExpectedImpactVersion)
}

func u03HTTPUpdate(t *testing.T, h *harness.Harness, input string) *stepOrganizationResponse {
	t.Helper()
	return stepOrganizationQuery(t, h, fmt.Sprintf(`mutation U03{...F} fragment F on Mutation{alias:updateScheduleTarget(input:{%s})}`, input))
}

func TestScheduleTargetUpdateNativeHTTPRoles(t *testing.T) {
	u03HTTPRoles(t, u03Harness)
}

func TestScheduleTargetUpdateBusinessHTTPRoles(t *testing.T) {
	u03HTTPRoles(t, u03BusinessHarness)
	t.Run("ordinary_default", func(t *testing.T) {
		u03HTTPRole(t, u03BusinessHarness(t), "ordinary_default")
	})
}

func TestScheduleTargetUpdateBusinessTargetScope(t *testing.T) {
	h := u03BusinessHarness(t)
	ikSetAuthority(t, h, "ORG_ADMIN", true)
	sd8DefaultAssignment(t, h, h.UUID("user-a"))
	root := h.UUID("schedule-b") // Normal Org B, with targets in Normal Org A.
	for _, kind := range []string{"user", "rotation"} {
		t.Run(kind, func(t *testing.T) {
			target := u03Target(t, h, kind)
			if kind == "user" {
				target.ID = sd7User(t, h)
				sd8Assign(t, h, target.ID, harness.SmokeOrganizationID)
			}
			before := stepOrganizationSnapshot(t, h)
			input := u03HTTPInput(t, root, target, "[{}]")
			response := u03HTTPUpdate(t, h, input)
			require.Len(t, response.Errors, 1)
			require.Equal(t, "does not exist", response.Errors[0].Message)
			require.Equal(t, before, stepOrganizationSnapshot(t, h))
			u03AssertNoSuccess(t, h)
			u03AssertTargetExists(t, h, target)
		})
	}
}

func u03HTTPRoles(t *testing.T, newHarness func(*testing.T) *harness.Harness) {
	t.Helper()
	for _, mode := range []string{"org_admin", "member", "foreign_org_admin", "foreign_pa", "default_pa"} {
		t.Run(mode, func(t *testing.T) {
			u03HTTPRole(t, newHarness(t), mode)
		})
	}
}

func u03HTTPRole(t *testing.T, h *harness.Harness, mode string) {
	t.Helper()
	actor := h.UUID("user-a")
	pa := mode == "foreign_pa" || mode == "default_pa"
	role, authority := "ORG_ADMIN", "org_admin"
	if mode == "member" {
		role, authority = "ORG_MEMBER", "org_member"
	}
	if pa {
		authority = "platform_admin"
	}
	ikSetAuthority(t, h, role, pa)
	home, org := harness.SmokeOrganizationID, harness.SmokeOrganizationID
	if mode == "default_pa" || mode == "ordinary_default" {
		sd8DefaultAssignment(t, h, actor)
		home, role = organization.DefaultOrganizationID, "NONE"
	}
	if mode == "foreign_pa" || mode == "foreign_org_admin" || home != harness.SmokeOrganizationID {
		org = h.UUID("org-b")
	}
	root := sd6Root(t, h, sraudit.Schedule, org)
	target := assignment.RawTarget{Type: assignment.TargetTypeUser, ID: sd7User(t, h)}
	sd8Assign(t, h, target.ID, org)
	id := u03Rule(t, h, root, target, 0)
	before := stepOrganizationSnapshot(t, h)
	input := u03HTTPInput(t, root, target, "[]")
	allowed := pa || mode == "org_admin"
	const defaultDenied = "access denied: operation is outside approved Default management"
	if allowed {
		input = u03HTTPConfirm(t, h, input, root, []string{id})
	} else if mode == "ordinary_default" {
		response := u03HTTPPreview(t, h, input)
		require.Len(t, response.Errors, 1)
		require.Equal(t, defaultDenied, response.Errors[0].Message)
	} else {
		// The existing presenter reports a closed preview refusal as a single
		// diagnostic. The denied mutation is checked separately below.
		expectPreviewRefusal := h.ExpectBackendError((&ds.DeletionSafetyError{Code: ds.DeletionUnavailable}).Error())
		response := u03HTTPPreview(t, h, input)
		expectPreviewRefusal()
		require.Len(t, response.Errors, 1)
		require.Equal(t, "unexpected error", response.Errors[0].Message)
	}
	require.Equal(t, before, stepOrganizationSnapshot(t, h))

	response := u03HTTPUpdate(t, h, input)
	if allowed {
		require.Empty(t, response.Errors)
		require.JSONEq(t, `{"alias":true}`, string(response.Data))
		require.Equal(t, 1, u03Count(t, h))
		require.Empty(t, u03IDs(t, h, "schedule_rules"))
		u03AssertScopedEffects(t, h, root, org, target, []string{id})
		require.Empty(t, u03ProductAuditRows(t, h), "clear has only the deletion witness")
	} else {
		require.Len(t, response.Errors, 1)
		require.NotEqual(t, "DELETION_CONFIRMATION_REQUIRED", response.Errors[0].Extensions["code"])
		require.Equal(t, before, stepOrganizationSnapshot(t, h))
		require.Equal(t, []string{id}, u03IDs(t, h, "schedule_rules"))
		u03AssertNoSuccess(t, h)
		if mode == "ordinary_default" {
			require.Equal(t, defaultDenied, response.Errors[0].Message)
			var count int
			require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `SELECT count(*) FROM schedule_rotation_delete_audit_events WHERE operation='updateScheduleTarget'`).Scan(&count))
			require.Zero(t, count, "rejected at admission before the mutation audit owner")
			require.Equal(t, 1, serviceManagementCount(t, h, "schedules", root))
			u03AssertTargetExists(t, h, target)
			t.Logf("ordinary Default rejected both preview and mutation; target schedule=%s org=%s rule=%s retained", root, org, id)
			return
		}
	}
	require.Equal(t, 1, serviceManagementCount(t, h, "schedules", root))
	u03AssertTargetExists(t, h, target)
	u03AssertHTTPAudit(t, h, actor, home, role, authority, root, org, allowed)
}

func u03AssertHTTPAudit(t *testing.T, h *harness.Harness, actor, home, role, authority, root, org string, allowed bool) {
	t.Helper()
	var kind, actualActor, actualHome, actualRole, actualAuthority, source, record, outcome, effects string
	var actualRoot, actualOrg sql.NullString
	var request, execution, attempt uuid.UUID
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `SELECT actor_kind,actor_id,home_organization_id,organization_role,
		authority_role,authority_source,root_id,target_organization_id,request_id,execution_id,attempt_id,record_kind,outcome,effects::text
		FROM schedule_rotation_delete_audit_events WHERE operation='updateScheduleTarget'`).Scan(
		&kind, &actualActor, &actualHome, &actualRole, &actualAuthority, &source, &actualRoot, &actualOrg,
		&request, &execution, &attempt, &record, &outcome, &effects))
	require.Equal(t, "human", kind)
	require.Equal(t, actor, actualActor)
	require.Equal(t, home, actualHome)
	require.Equal(t, role, actualRole)
	require.Equal(t, authority, actualAuthority)
	require.Equal(t, "current_local_user_organization_at_admission", source)
	for _, id := range []uuid.UUID{request, execution, attempt} {
		require.NotEqual(t, uuid.Nil, id)
	}
	require.NotEqual(t, request, execution)
	require.NotEqual(t, request, attempt)
	require.NotEqual(t, execution, attempt)
	if allowed {
		require.Equal(t, sql.NullString{String: root, Valid: true}, actualRoot)
		require.Equal(t, sql.NullString{String: org, Valid: true}, actualOrg)
		require.Equal(t, "success_witness", record)
		require.Equal(t, "committed", outcome)
	} else {
		require.False(t, actualRoot.Valid)
		require.False(t, actualOrg.Valid)
		require.Equal(t, "attempt_observation", record)
		require.NotEqual(t, "committed", outcome)
		require.JSONEq(t, "[]", effects)
	}
	t.Logf("durable %s actor=%s authority=%s home=%s target_schedule=%s target_org=%s request=%s execution=%s attempt=%s",
		record, actor, authority, home, actualRoot.String, actualOrg.String, request, execution, attempt)
}
