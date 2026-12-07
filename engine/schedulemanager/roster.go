package schedulemanager

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/internal/scheduledataref"
	"github.com/target/goalert/util"
)

var errInvalidRosterSource = errors.New("invalid schedule roster source")

// EscalationRosterScope limits which materialized Schedule candidates need to
// be checked. A null ServiceID includes all policies. DueOnly limits the
// calculation to policies that could advance in any cycle creation branch.
type EscalationRosterScope struct {
	ServiceID uuid.NullUUID
	DueOnly   bool
}

// ResolveEscalationScheduleRosters validates active materialized Schedule
// candidates against current configuration in the caller's snapshot.
func ResolveEscalationScheduleRosters(ctx context.Context, tx *sql.Tx, scope EscalationRosterScope) (json.RawMessage, error) {
	rows, err := tx.QueryContext(ctx, `
		select distinct sched.id
		from escalation_policy_actions action
		join escalation_policy_steps step on step.id = action.escalation_policy_step_id
		join escalation_policies ep on ep.id = step.escalation_policy_id
		join schedules sched on sched.id = action.schedule_id and sched.organization_id = ep.organization_id
		where exists (
			select 1 from schedule_on_call_users oc
			where oc.schedule_id = sched.id and oc.end_time is null
		) and ($1::uuid is null or exists (
			select 1 from services svc
			where svc.id = $1 and svc.escalation_policy_id = ep.id
				and svc.organization_id = ep.organization_id
		)) and (not $2::bool or exists (
			select 1 from escalation_policy_state state
			where state.escalation_policy_id = ep.id and (
				state.last_escalation is null or state.escalation_policy_step_id is null
				or state.next_escalation < now() or state.force_escalation
			)
		))`, scope.ServiceID, scope.DueOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var schedules []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		schedules = append(schedules, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	rosters := make(map[string][]string, len(schedules))
	if len(schedules) == 0 {
		return json.Marshal(rosters)
	}
	inputs, now, err := loadRosterInputs(ctx, tx, schedules)
	if err != nil {
		return nil, err
	}
	for id, info := range inputs {
		// Invalid configuration cannot authorize this Schedule's old rows.
		// Other Schedules and Actions can continue in the same transaction.
		if info != nil {
			rosters[id.String()] = rosterUsers(info, now)
		}
	}
	return json.Marshal(rosters)
}

// ResolveRoster uses the same staffing calculation as materialization. A caller
// must check the returned candidates' current affiliation against the Schedule
// in the same transaction before disclosing names or using the roster.
func ResolveRoster(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID) ([]string, error) {
	inputs, now, err := loadRosterInputs(ctx, tx, []uuid.UUID{scheduleID})
	if err != nil {
		return nil, err
	}
	info, ok := inputs[scheduleID]
	if !ok {
		return nil, sql.ErrNoRows
	}
	if info == nil {
		return nil, errInvalidRosterSource
	}
	return rosterUsers(info, now), nil
}

// ResolveRosters validates the exact current roster of each published schedule
// in the caller's snapshot, using the same source as ResolveRoster.
func ResolveRosters(ctx context.Context, tx *sql.Tx, ids []uuid.UUID) (map[uuid.UUID][]string, error) {
	result := make(map[uuid.UUID][]string, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	inputs, now, err := loadRosterInputs(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		info := inputs[id]
		if info == nil {
			return nil, errInvalidRosterSource
		}
		result[id] = rosterUsers(info, now)
	}
	return result, nil
}

// loadRosterInputs batches source reads for the selected schedules. A nil
// updateInfo denotes an existing Schedule whose configuration cannot be used.
func loadRosterInputs(ctx context.Context, tx *sql.Tx, scheduleIDs []uuid.UUID) (map[uuid.UUID]*updateInfo, time.Time, error) {
	q := gadb.New(tx)
	now, err := q.Now(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	sources, err := q.SchedMgrRosterSources(ctx, scheduleIDs)
	if err != nil {
		return nil, time.Time{}, err
	}
	inputs := make(map[uuid.UUID]*updateInfo, len(sources))
	for _, source := range sources {
		inputs[source.ID] = nil
		info := &updateInfo{}
		if _, err := scheduledataref.Users(source.ScheduleData, source.ID); err != nil {
			continue
		}
		if err := json.Unmarshal(source.ScheduleData, &info.ScheduleData); err != nil {
			continue
		}
		info.TimeZone, err = util.LoadLocation(source.TimeZone)
		if err != nil {
			continue
		}
		inputs[source.ID] = info
	}
	rules, err := q.SchedMgrRules(ctx, scheduleIDs)
	if err != nil {
		return nil, time.Time{}, err
	}
	for _, row := range rules {
		if info := inputs[row.ScheduleID]; info != nil {
			info.Rules = append(info.Rules, row)
		}
	}
	overrides, err := q.SchedMgrOverrides(ctx, scheduleIDs)
	if err != nil {
		return nil, time.Time{}, err
	}
	for _, row := range overrides {
		if info := inputs[row.TgtScheduleID]; info != nil {
			info.ActiveOverrides = append(info.ActiveOverrides, row)
		}
	}
	return inputs, now, nil
}

func rosterUsers(info *updateInfo, now time.Time) []string {
	users := info.calcLatestOnCall(now)
	ids := make([]string, 0, users.Cardinality())
	for _, id := range users.ToSlice() {
		ids = append(ids, id.String())
	}
	return ids
}
