package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/assignment"
	ds "github.com/target/goalert/deletionsafety"
	collector "github.com/target/goalert/deletionsafety/postgres"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	guard "github.com/target/goalert/internal/deletionguard"
	"github.com/target/goalert/override"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/util/sqlutil"
)

func overrideWait(t *testing.T, ctx context.Context, db *sql.DB, pid int, done <-chan error) {
	t.Helper()
	for {
		var blocked bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&blocked))
		if blocked {
			return
		}
		select {
		case err := <-done:
			require.FailNow(t, "writer did not block", "%v", err)
		default:
		}
		require.NoError(t, ctx.Err())
	}
}

func TestPostgresDeletionEnforcementOverrideWriters(t *testing.T) {
	base, uri, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "OverrideProfileTest")
	kinds := []string{"create", "update", "foreign_override", "find_for_update", "find_unscoped", "unscoped_reparent", "delete", "reparent", "add_user", "remove_user", "start", "end", "ended_to_future", "active_to_ended", "schedule_delete", "schedule_scope", "user_role", "assignment", "assignment_scope", "remove_assignment_scope", "organization", "normal_organization", "cleanup"}
	for _, first := range []string{"writer", "delete"} {
		for _, kind := range kinds {
			t.Run(first+"_"+kind, func(t *testing.T) {
				f := overrideProfileFixture(t, ctx, db)
				other := overrideProfileFixture(t, ctx, db)
				if kind == "cleanup" {
					enforcementExec(t, ctx, db, `UPDATE user_overrides SET start_time=$2,end_time=$3 WHERE id=$1`, f.override, f.now.Add(-49*time.Hour), f.now.Add(-48*time.Hour))
				}
				if kind == "active_to_ended" {
					enforcementExec(t, ctx, db, `UPDATE user_overrides SET start_time=$2,end_time=$3 WHERE id=$1`, f.override, f.now.Add(-time.Hour), f.now.Add(time.Hour))
				}
				store, err := override.NewStore(ctx, db)
				require.NoError(t, err)
				writer := epProfileWriter(t, ctx, db)
				defer func() { _ = writer.Rollback() }()
				var pid int
				require.NoError(t, writer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
				run := func() error {
					var q string
					args := []any{f.override}
					switch kind {
					case "create":
						_, err := store.CreateUserOverrideTxScoped(ctx, writer, &override.UserOverride{Target: assignment.ScheduleTarget(f.schedule.String()), AddUserID: f.user.String(), Start: f.now.Add(4 * time.Hour), End: f.now.Add(5 * time.Hour)}, &f.org)
						return err
					case "update":
						return store.UpdateUserOverrideTxScoped(ctx, writer, &override.UserOverride{ID: f.override.String(), Target: assignment.ScheduleTarget(f.schedule.String()), AddUserID: f.user.String(), RemoveUserID: f.actor.String(), Start: f.now.Add(-4 * time.Hour), End: f.now.Add(2 * time.Hour)}, &f.org)
					case "foreign_override":
						return store.UpdateUserOverrideTxScoped(ctx, writer, &override.UserOverride{ID: other.override.String(), Target: assignment.ScheduleTarget(other.schedule.String()), AddUserID: other.user.String(), RemoveUserID: other.actor.String(), Start: other.now.Add(time.Hour), End: other.now.Add(2 * time.Hour)}, &other.org)
					case "find_for_update":
						_, err := store.FindOneUserOverrideTxScoped(ctx, writer, f.override.String(), true, &f.org)
						return err
					case "find_unscoped":
						_, err := store.FindOneUserOverrideTx(ctx, writer, f.override.String(), false)
						return err
					case "unscoped_reparent":
						return store.UpdateUserOverrideTx(ctx, writer, &override.UserOverride{ID: f.override.String(), Target: assignment.ScheduleTarget(f.otherSchedule.String()), AddUserID: f.user.String(), RemoveUserID: f.actor.String(), Start: f.now.Add(time.Hour), End: f.now.Add(2 * time.Hour)})
					case "delete":
						q = `DELETE FROM user_overrides WHERE id=$1`
					case "reparent":
						q = `UPDATE user_overrides SET tgt_schedule_id=$2 WHERE id=$1`
						args = append(args, f.otherSchedule)
					case "add_user":
						q = `UPDATE user_overrides SET add_user_id=NULL WHERE id=$1`
					case "remove_user":
						q = `UPDATE user_overrides SET remove_user_id=NULL WHERE id=$1`
					case "start":
						q = `UPDATE user_overrides SET start_time=start_time-'1 minute'::interval WHERE id=$1`
					case "end":
						q = `UPDATE user_overrides SET end_time=end_time+'1 minute'::interval WHERE id=$1`
					case "ended_to_future":
						q = `UPDATE user_overrides SET start_time=$2,end_time=$3 WHERE id=$1`
						args = append(args, f.now.Add(time.Hour), f.now.Add(2*time.Hour))
					case "active_to_ended":
						q = `UPDATE user_overrides SET end_time=$2 WHERE id=$1`
						args = append(args, f.now.Add(-time.Minute))
					case "schedule_delete":
						q = `DELETE FROM schedules WHERE id=$1`
						args = []any{f.schedule}
					case "schedule_scope":
						q = `UPDATE schedules SET organization_id=$2 WHERE id=$1`
						args = []any{f.schedule, other.org}
					case "user_role":
						q = `UPDATE users SET role='unknown' WHERE id=$1`
						args = []any{f.user}
					case "assignment":
						q = `UPDATE user_organization_assignments SET organization_role='ORG_MEMBER' WHERE user_id=$1`
						args = []any{f.user}
					case "assignment_scope", "remove_assignment_scope":
						q = `UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`
						user := f.user
						if kind == "remove_assignment_scope" {
							user = f.actor
						}
						args = []any{user, other.org}
					case "organization":
						q = `UPDATE organizations SET display_name=display_name WHERE id=$1`
						args = []any{f.org}
					case "normal_organization":
						q = `UPDATE normal_organizations SET organization_id=organization_id WHERE organization_id=$1`
						args = []any{f.org}
					case "cleanup":
						_, err := gadb.New(writer).CleanupMgrDeleteOldOverrides(ctx, 1)
						return err
					}
					_, err := writer.ExecContext(ctx, q, args...)
					return err
				}
				app := enforcementApp(t, ctx, db)
				confirm := enforcementPreview(t, ctx, app, overrideProfilePreviewInput(f.override)...)
				if first == "writer" {
					switch kind {
					case "schedule_scope", "user_role", "assignment", "assignment_scope", "remove_assignment_scope":
						checkOverrideWriter(t, base, ctx, db, app, f, other, kind, confirm, func() {
							require.NoError(t, run())
							checkWriterConflict(t, ctx, uri, func(a *graphqlapp.App) (bool, error) {
								return a.Mutation().DeleteAll(ctx, overrideProfileInput(f.override), confirm)
							})
							require.NoError(t, writer.Commit())
						})
						return
					}
					require.NoError(t, run())
					_, err = app.Mutation().DeleteAll(ctx, overrideProfileInput(f.override), confirm)
					enforceCode(t, err, ds.DeletionUnavailable)
					require.Zero(t, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_override_delete_audit_events WHERE root_id=$1 AND outcome='committed'`, f.override))
					require.NoError(t, writer.Commit())
					_, err = app.Mutation().DeleteAll(ctx, overrideProfileInput(f.override), confirm)
					switch kind {
					case "create", "foreign_override", "find_for_update", "find_unscoped", "organization", "normal_organization":
						require.NoError(t, err)
					case "delete", "schedule_delete", "cleanup":
						enforceCode(t, err, ds.DeletionDependencyChanged)
					default:
						enforceCode(t, err, ds.DeletionDependencyChanged)
						fresh := enforcementPreview(t, ctx, app, overrideProfilePreviewInput(f.override)...)
						_, err = app.Mutation().DeleteAll(ctx, overrideProfileInput(f.override), fresh)
						require.NoError(t, err)
					}
				} else {
					traced, barrier := overrideProfileTraced(t, uri, "VALUES($1,'certified'")
					app = enforcementApp(t, ctx, traced)
					deleted := make(chan error, 1)
					go func() {
						_, err := app.Mutation().DeleteAll(ctx, overrideProfileInput(f.override), confirm)
						deleted <- err
					}()
					select {
					case <-barrier.arrived:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					done := make(chan error, 1)
					go func() { done <- run() }()
					overrideWait(t, ctx, db, pid, done)
					close(barrier.resume)
					require.NoError(t, <-deleted)
					writerErr := <-done
					if kind == "update" {
						require.ErrorContains(t, writerErr, "user override not found")
						require.NoError(t, writer.Rollback())
					} else {
						require.NoError(t, writerErr)
						require.NoError(t, writer.Commit())
					}
					require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_override_delete_audit_events WHERE root_id=$1 AND outcome='committed'`, f.override))
				}
			})
		}
	}
}

func checkOverrideWriter(t *testing.T, base, ctx context.Context, db *sql.DB, app *graphqlapp.App, f, other scheduleProfileFixture, kind string, systemConfirm *graphql2.DeletionSafetyConfirmationInput, write func()) {
	t.Helper()
	actor := previewAdmit(t, base, db, f.actor)
	input := overrideProfileInput(f.override)
	targets := overrideProfilePreviewInput(f.override)
	prior := enforcementPreview(t, actor, app, targets...)
	checkHumanHome(t, ctx, db, f.actor, f.org, "user", "ORG_ADMIN")
	checkHumanHome(t, ctx, db, f.user, f.org, "user", "ORG_ADMIN")
	rows := writerDigest(t, ctx, db, "user_overrides")
	write()
	org, addOrg, removeOrg, role, orgRole := f.org, f.org, f.org, "user", "ORG_ADMIN"
	manager := f.actor
	switch kind {
	case "schedule_scope":
		org, manager = other.org, other.actor
	case "remove_assignment_scope":
		removeOrg, manager = other.org, f.user
	case "assignment_scope":
		addOrg = other.org
	case "user_role":
		role = "unknown"
	case "assignment":
		orgRole = "ORG_MEMBER"
	}
	checkHumanHome(t, ctx, db, f.user, addOrg, role, orgRole)
	checkHumanHome(t, ctx, db, f.actor, removeOrg, "user", "ORG_ADMIN")
	require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_overrides o JOIN schedules s ON s.id=o.tgt_schedule_id
 WHERE o.id=$1 AND s.id=$2 AND s.organization_id=$3 AND o.add_user_id=$4 AND o.remove_user_id=$5`, f.override, f.schedule, org, f.user, f.actor))
	// System retains scope. A moved Human or parent also requires a new authorization decision.
	ok, err := app.Mutation().DeleteAll(ctx, input, systemConfirm)
	require.False(t, ok)
	enforceCode(t, err, ds.DeletionDependencyChanged)
	require.NotEqual(t, systemConfirm.ExpectedImpactVersion, enforcementPreview(t, ctx, app, targets...).ExpectedImpactVersion)
	checkHumanHome(t, ctx, db, manager, org, "user", "ORG_ADMIN")
	current := previewAdmit(t, base, db, manager)
	fresh := enforcementPreview(t, current, app, targets...)
	ok, err = app.Mutation().DeleteAll(actor, input, prior)
	require.False(t, ok)
	if manager == f.actor {
		enforceCode(t, err, ds.DeletionDependencyChanged)
		require.NotEqual(t, prior.ExpectedImpactVersion, fresh.ExpectedImpactVersion)
	} else {
		enforceCode(t, err, ds.DeletionUnavailable)
		for _, denied := range []context.Context{actor, previewAdmit(t, base, db, f.actor)} {
			_, err = app.Query().DeletionPreview(denied, previewInput(graphql2.DeletionTargetTypeUserOverride, f.override), nil, nil)
			enforceCode(t, err, ds.DeletionUnavailable)
			ok, err = app.Mutation().DeleteAll(denied, input, fresh)
			require.False(t, ok)
			enforceCode(t, err, ds.DeletionUnavailable)
		}
	}
	require.Equal(t, rows, writerDigest(t, ctx, db, "user_overrides"))
	t.Logf("stale confirmation rejected, original actor authorized=%t", manager == f.actor)
	deleteHistoricalOverride(t, current, db, app, f, manager, org, fresh)
}

func deleteHistoricalOverride(t *testing.T, human context.Context, db *sql.DB, app *graphqlapp.App, f scheduleProfileFixture, actor, org uuid.UUID, c *graphql2.DeletionSafetyConfirmationInput) {
	t.Helper()
	const successes = `SELECT count(*) FROM user_override_delete_audit_events WHERE root_id=$1 AND outcome='committed'`
	require.Zero(t, enforcementCount(t, human, db, successes, f.override))
	retained := func() string {
		var digest string
		require.NoError(t, db.QueryRowContext(human, `SELECT md5(coalesce(jsonb_agg(to_jsonb(o) ORDER BY o.id)::text,'[]')) FROM user_overrides o WHERE id<>$1`, f.override).Scan(&digest))
		return digest
	}
	before := retained()
	people := admissionRows(t, human, db, "users", "user_organization_assignments", "schedules")
	ok, err := app.Mutation().DeleteAll(human, overrideProfileInput(f.override), c)
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, enforcementCount(t, human, db, `SELECT count(*) FROM user_overrides WHERE id=$1`, f.override))
	require.Equal(t, before, retained())
	require.Equal(t, people, admissionRows(t, human, db, "users", "user_organization_assignments", "schedules"))
	require.Equal(t, 1, enforcementCount(t, human, db, successes, f.override))
	require.Equal(t, 1, enforcementCount(t, human, db, successes+` AND actor_kind='human' AND actor_id=$2 AND target_organization_id=$3 AND parent_schedule_id=$4 AND record_kind='success_witness'`, f.override, actor, org, f.schedule))
	overrideProfileRetained(t, human, db, f)
	t.Log("only selected Override removed, one Human witness")
}

func TestPostgresDeletionEnforcementOverrideInvalidAndMixed(t *testing.T) {
	base, _, db := boundedAuditDB(t, len(Names()))
	ctx := permission.SystemContext(base, "OverrideProfileTest")
	app := enforcementApp(t, ctx, db)
	for _, kind := range []string{"foreign_add", "foreign_remove", "missing_assignment", "unknown_user", "invalid_time", "infinite_time", "equal_users", "missing_schedule", "missing_user"} {
		t.Run(kind, func(t *testing.T) {
			f, other := overrideProfileFixture(t, ctx, db), overrideProfileFixture(t, ctx, db)
			tx := nrBegin(t, ctx, db)
			var q string
			var foreignKey, definition string
			args := []any{f.override}
			switch kind {
			case "foreign_add":
				q = `UPDATE user_overrides SET add_user_id=$2 WHERE id=$1`
				args = append(args, other.user)
			case "foreign_remove":
				q = `UPDATE user_overrides SET remove_user_id=$2 WHERE id=$1`
				args = append(args, other.user)
			case "missing_assignment":
				q = `DELETE FROM user_organization_assignments WHERE user_id=$1`
				args = []any{f.user}
			case "unknown_user":
				q = `UPDATE users SET role='unknown' WHERE id=$1`
				args = []any{f.user}
			case "invalid_time":
				q = `UPDATE user_overrides SET start_time=end_time WHERE id=$1`
			case "infinite_time":
				q = `UPDATE user_overrides SET end_time='infinity' WHERE id=$1`
			case "equal_users":
				q = `UPDATE user_overrides SET remove_user_id=add_user_id WHERE id=$1`
			case "missing_schedule", "missing_user":
				// Model an existing orphan in the disposable database. Only the
				// specific FK is suspended while seeding the row. Reinstall the
				// original enforcement for new writes before invoking the oracle.
				if kind == "missing_schedule" {
					q = `UPDATE user_overrides SET tgt_schedule_id=$2 WHERE id=$1`
					foreignKey = "user_overrides_tgt_schedule_id_fkey"
				} else {
					q = `UPDATE user_overrides SET add_user_id=$2 WHERE id=$1`
					foreignKey = "user_overrides_add_user_id_fkey"
				}
				require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='user_overrides'::regclass AND conname=$1 AND convalidated`, foreignKey).Scan(&definition))
				_, err := tx.ExecContext(ctx, `ALTER TABLE user_overrides DROP CONSTRAINT `+foreignKey)
				require.NoError(t, err)
				args = append(args, uuid.New())
			}
			_, err := tx.ExecContext(ctx, q, args...)
			switch kind {
			case "foreign_add", "foreign_remove", "missing_assignment", "unknown_user":
				require.NoError(t, err)
				// Exercise the warning and confirmation path on an upcoming Override.
				_, err = tx.ExecContext(ctx, `UPDATE user_overrides SET start_time=$2,end_time=$3 WHERE id=$1`, f.override, f.now.Add(time.Hour), f.now.Add(2*time.Hour))
				require.NoError(t, err)
				require.NoError(t, tx.Commit())
				checkHistoricalOverride(t, base, db, app, f, other, kind)
				return
			}
			if foreignKey != "" {
				require.NoError(t, err, "missing-reference fixture must reach the native oracle")
				_, err = tx.ExecContext(ctx, `ALTER TABLE user_overrides ADD CONSTRAINT `+foreignKey+` `+definition+` NOT VALID`)
				require.NoError(t, err)
			}
			if kind == "invalid_time" || kind == "equal_users" {
				pg := sqlutil.MapError(err)
				require.NotNil(t, pg)
				require.Equal(t, "23514", pg.Code)
				constraint := "user_overrides_check"
				if kind == "equal_users" {
					constraint += "2"
				}
				require.Equal(t, constraint, pg.ConstraintName)
				require.NoError(t, tx.Rollback())
				require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_overrides WHERE id=$1 AND start_time<end_time AND add_user_id<>remove_user_id`, f.override))
				return
			}
			require.NoError(t, err)
			_, err = collector.Enforce(ctx, tx, overrideProfileSelectors(f.override), "", true, authorizeDeletionFixture(overrideProfileRoot(f.override)))
			enforceCode(t, err, ds.DeletionUnavailable)
			require.NoError(t, tx.Rollback())
			require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_overrides WHERE id=$1`, f.override))
		})
	}
	f := overrideProfileFixture(t, ctx, db)
	for _, typ := range []assignment.TargetType{assignment.TargetTypeSchedule, assignment.TargetTypeUser, assignment.TargetTypeRotation, assignment.TargetTypeService, assignment.TargetTypeEscalationPolicy, assignment.TargetTypeContactMethod, assignment.TargetTypeNotificationRule} {
		raw := append(overrideProfileInput(f.override), assignment.RawTarget{Type: typ, ID: uuid.NewString()})
		_, err := app.Mutation().DeleteAll(ctx, raw, nil)
		require.Error(t, err)
		require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_overrides WHERE id=$1`, f.override))
	}
	require.Contains(t, enforcementHTTP(t, ctx, app, overrideProfileInput(f.override), nil, true), `"deleteAll":true`)
	// Ended roots need no warning confirmation on the original GraphQL API.
	overrideProfileRetained(t, ctx, db, f)
}

func checkHistoricalOverride(t *testing.T, base context.Context, db *sql.DB, app *graphqlapp.App, f, other scheduleProfileFixture, kind string) {
	t.Helper()
	checkHumanHome(t, base, db, f.actor, f.org, "user", "ORG_ADMIN")
	checkHumanHome(t, base, db, other.user, other.org, "user", "ORG_ADMIN")
	add, remove, hidden := f.user, f.actor, f.user
	switch kind {
	case "foreign_add":
		add, hidden = other.user, other.user
	case "foreign_remove":
		checkHumanHome(t, base, db, f.user, f.org, "user", "ORG_ADMIN")
		remove, hidden = other.user, other.user
	case "missing_assignment":
		require.Zero(t, enforcementCount(t, base, db, `SELECT count(*) FROM user_organization_assignments WHERE user_id=$1`, f.user))
	case "unknown_user":
		checkHumanHome(t, base, db, f.user, f.org, "unknown", "ORG_ADMIN")
	}
	require.Equal(t, 1, enforcementCount(t, base, db, `SELECT count(*) FROM user_overrides o JOIN schedules s ON s.id=o.tgt_schedule_id
 WHERE o.id=$1 AND s.id=$2 AND s.organization_id=$3 AND o.add_user_id=$4 AND o.remove_user_id=$5`, f.override, f.schedule, f.org, add, remove))
	human := previewAdmit(t, base, db, f.actor)
	before := writerDigest(t, base, db, "user_overrides")
	checkHumanHome(t, base, db, other.actor, other.org, "user", "ORG_ADMIN")
	parent, foreign := f.schedule.String(), other.actor.String()
	_, err := app.Mutation().CreateUserOverride(human, graphql2.CreateUserOverrideInput{ScheduleID: &parent, Start: f.now.Add(4 * time.Hour), End: f.now.Add(5 * time.Hour), AddUserID: &foreign})
	require.ErrorContains(t, err, "user does not exist")
	ok, err := app.Mutation().UpdateUserOverride(human, graphql2.UpdateUserOverrideInput{ID: f.override.String(), AddUserID: &foreign})
	require.False(t, ok)
	require.ErrorContains(t, err, "user does not exist")
	p, err := app.Query().DeletionPreview(human, previewInput(graphql2.DeletionTargetTypeUserOverride, f.override), nil, nil)
	require.NoError(t, err)
	require.True(t, p.Complete && p.CanProceed && p.RequiresConfirmation)
	data, err := json.Marshal(p)
	require.NoError(t, err)
	require.NotContains(t, string(data), hidden.String())
	require.Contains(t, string(data), f.override.String())
	require.Contains(t, string(data), f.schedule.String())
	c := &graphql2.DeletionSafetyConfirmationInput{ExpectedImpactVersion: p.ImpactVersion, AcknowledgeImpacts: true}
	ok, err = app.Mutation().DeleteAll(human, overrideProfileInput(f.override), nil)
	require.False(t, ok)
	enforceCode(t, err, ds.DeletionConfirmationRequired)
	for _, ids := range [][]uuid.UUID{{other.override}, {f.override, other.override}} {
		ok, err = app.Mutation().DeleteAll(human, overrideProfileInput(ids...), c)
		require.False(t, ok)
		enforceCode(t, err, ds.DeletionUnavailable)
	}
	require.Equal(t, before, writerDigest(t, base, db, "user_overrides"))
	require.Zero(t, enforcementCount(t, base, db, `SELECT count(*) FROM user_override_delete_audit_events WHERE root_id=$1 AND outcome='committed'`, other.override))
	deleteHistoricalOverride(t, human, db, app, f, f.actor, f.org, c)
}

func TestPostgresDeletionEnforcementOverrideWitnessTamper(t *testing.T) {
	ctx, _, db := boundedAuditDB(t, len(Names()))
	ctx = permission.SystemContext(ctx, "OverrideProfileTest")
	f := overrideProfileFixture(t, ctx, db)
	version := overrideProfileVersion(t, ctx, db, f.override)
	for _, change := range []string{`nonce=gen_random_uuid()`, `profile='schedule-only-v1'`, `xid='foreign'`, `raw_hash=decode('00','hex')`, `effective_hash=decode('00','hex')`} {
		tx := nrBegin(t, ctx, db)
		bound := overrideProfileEnforce(t, ctx, tx, f.override, version)
		_, err := tx.ExecContext(ctx, `SAVEPOINT original_witness`)
		require.NoError(t, err)
		_, err = tx.ExecContext(ctx, `UPDATE pg_temp.d09_nr_deletion_witness SET `+change+` WHERE phase='certified'`)
		require.NoError(t, err)
		_, err = guard.ConsumeUserOverride(bound, tx, []string{f.override.String()})
		enforceCode(t, err, ds.DeletionUnavailable)
		_, err = tx.ExecContext(ctx, `ROLLBACK TO original_witness`)
		require.NoError(t, err)
		_, err = guard.ConsumeUserOverride(bound, tx, []string{f.override.String()})
		enforceCode(t, err, ds.DeletionUnavailable)
		require.NoError(t, tx.Rollback())
	}
	app := enforcementApp(t, ctx, db)
	tx := nrBegin(t, ctx, db)
	bound := overrideProfileEnforce(t, ctx, tx, f.override, version)
	for _, consume := range []func(context.Context, *sql.Tx, []string) ([]string, error){guard.ConsumeNR, guard.ConsumeCM, guard.ConsumeService, guard.ConsumeEP, guard.ConsumeSchedule, guard.ConsumeRotation} {
		_, err := consume(bound, tx, []string{f.override.String()})
		enforceCode(t, err, ds.DeletionUnavailable)
	}
	require.NoError(t, tx.Rollback())
	// A Schedule capability for an owned CASCADE cannot be used as an explicit root.
	tx = nrBegin(t, ctx, db)
	v := scheduleProfileVersion(t, ctx, db, f.schedule)
	parent := scheduleProfileEnforce(t, ctx, tx, f.schedule, v)
	_, err := app.OverrideStore.DeleteUserOverrideForAuditTx(parent, tx, []string{f.override.String()}, nil)
	enforceCode(t, err, ds.DeletionUnavailable)
	require.NoError(t, tx.Rollback())
	overrideProfileNoSuccess(t, ctx, db)
}

func TestPostgresDeletionEnforcementOverrideObservation(t *testing.T) {
	ctx, _, db := boundedAuditDB(t, len(Names()))
	ctx = permission.SystemContext(ctx, "OverrideProfileTest")
	for _, boundary := range []string{"start", "end"} {
		t.Run(boundary, func(t *testing.T) {
			f := overrideProfileFixture(t, ctx, db)
			// The database defines the interval. Waiting observes SQL clock_timestamp,
			// never sleeps or reads a Go wall clock to guess transaction ordering.
			if boundary == "start" {
				enforcementExec(t, ctx, db, `UPDATE user_overrides SET start_time=clock_timestamp()+'300 milliseconds'::interval,end_time=clock_timestamp()+'1 hour'::interval WHERE id=$1`, f.override)
			} else {
				enforcementExec(t, ctx, db, `UPDATE user_overrides SET start_time=clock_timestamp()-'1 hour'::interval,end_time=clock_timestamp()+'300 milliseconds'::interval WHERE id=$1`, f.override)
			}
			old := overrideProfileVersion(t, ctx, db, f.override)
			tx := nrBegin(t, ctx, db)
			checked, _, err := guard.StabilizeUserOverride(ctx, tx, overrideProfileSelectors(f.override))
			require.NoError(t, err)
			root := overrideProfileRoot(f.override)
			first, err := collector.Collect(checked, tx, root, collector.Recheck, collector.Limits{}, authorizeDeletionFixture(root))
			require.NoError(t, err)
			for {
				var reached bool
				q := fmt.Sprintf(`SELECT clock_timestamp()>%s_time FROM user_overrides WHERE id=$1`, boundary)
				require.NoError(t, db.QueryRowContext(ctx, q, f.override).Scan(&reached))
				if reached {
					break
				}
				require.NoError(t, ctx.Err())
			}
			second, err := collector.Collect(checked, tx, root, collector.Recheck, collector.Limits{}, authorizeDeletionFixture(root))
			require.NoError(t, err)
			require.Equal(t, first.ObservedAt, second.ObservedAt)
			require.Equal(t, deletionPlan(t, root, first).ImpactVersion(), deletionPlan(t, root, second).ImpactVersion())
			// Domain exact [start,end) edges against this actual DB observation.
			observed := first.ObservedAt
			state, err := ds.ClassifyPeriod(observed, observed.Add(time.Hour), observed)
			require.NoError(t, err)
			require.Equal(t, ds.PeriodActive, state)
			state, err = ds.ClassifyPeriod(observed.Add(-time.Hour), observed, observed)
			require.NoError(t, err)
			require.Equal(t, ds.PeriodEnded, state)
			require.NoError(t, tx.Rollback())
			fresh := overrideProfileVersion(t, ctx, db, f.override)
			require.NotEqual(t, old, fresh)
			app := enforcementApp(t, ctx, db)
			_, err = app.Mutation().DeleteAll(ctx, overrideProfileInput(f.override), &graphql2.DeletionSafetyConfirmationInput{ExpectedImpactVersion: old, AcknowledgeImpacts: true})
			enforceCode(t, err, ds.DeletionDependencyChanged)
		})
	}
}

func TestPostgresDeletionEnforcementOverrideControllerMissingInsert(t *testing.T) {
	ctx, uri, db := boundedAuditDB(t, len(Names()))
	ctx = permission.SystemContext(ctx, "OverrideProfileTest")
	f := overrideProfileFixture(t, ctx, db)
	missing := uuid.New()
	traced, b := overrideProfileTraced(t, uri, "VALUES($1,'certified'")
	app := enforcementApp(t, ctx, traced)
	confirm := enforcementPreview(t, ctx, app, overrideProfilePreviewInput(f.override)...)
	deleted := make(chan error, 1)
	go func() {
		_, err := app.Mutation().DeleteAll(ctx, overrideProfileInput(f.override, missing, uuid.Nil), confirm)
		deleted <- err
	}()
	select {
	case <-b.arrived:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writer := epProfileWriter(t, ctx, db)
	done := nrWaiter(t, ctx, db, writer, `INSERT INTO user_overrides(id,tgt_schedule_id,add_user_id,start_time,end_time) VALUES($1,$2,$3,$4,$5)`, missing, f.schedule, f.user, f.now.Add(4*time.Hour), f.now.Add(5*time.Hour))
	close(b.resume)
	require.NoError(t, <-deleted)
	require.NoError(t, <-done)
	require.NoError(t, writer.Commit())
	require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_overrides WHERE id=$1`, missing))
	require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_override_delete_audit_events WHERE outcome='committed' AND root_id=$1`, f.override))
	require.Zero(t, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_override_delete_audit_events WHERE outcome='committed' AND root_id=$1`, missing))
	overrideProfileRetained(t, ctx, db, f)
}

func TestPostgresDeletionEnforcementOverrideBudgetAndCancellation(t *testing.T) {
	ctx, _, db := boundedAuditDB(t, len(Names()))
	ctx = permission.SystemContext(ctx, "OverrideProfileTest")
	f := overrideProfileFixture(t, ctx, db)
	for _, dimension := range []string{"rows", "queries"} {
		limits := collector.DefaultLimits()
		if dimension == "rows" {
			limits.MaxRows = 1
		} else {
			limits.MaxQueries = 1
		}
		_, err := collectDeletion(t, ctx, db, overrideProfileRoot(f.override), limits)
		enforceCode(t, err, ds.DeletionPreviewLimitExceeded)
	}
	for _, after := range []bool{false, true} {
		child, cancel := context.WithCancel(ctx)
		tx := nrBegin(t, ctx, db)
		store, err := override.NewStore(ctx, db)
		require.NoError(t, err)
		if after {
			bound := overrideProfileEnforce(t, child, tx, f.override, overrideProfileVersion(t, ctx, db, f.override))
			cancel()
			_, err = store.DeleteUserOverrideForAuditTx(bound, tx, []string{f.override.String()}, nil)
			require.Error(t, err)
		} else {
			cancel()
			_, err = collector.Enforce(child, tx, overrideProfileSelectors(f.override), "", true, authorizeDeletionFixture(overrideProfileRoot(f.override)))
			require.Error(t, err)
		}
		require.NoError(t, tx.Rollback())
		require.Equal(t, 1, enforcementCount(t, ctx, db, `SELECT count(*) FROM user_overrides WHERE id=$1`, f.override))
	}
	overrideProfileNoSuccess(t, ctx, db)
}
