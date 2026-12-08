package oncall

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/engine/schedulemanager"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/override"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/schedule/rule"
	"github.com/target/goalert/util"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation/validate"
)

// ScheduleOnCallUser represents a currently on-call user for a schedule.
type ScheduleOnCallUser struct {
	ID   string
	Name string
}

// ServiceOnCallUser represents a currently on-call user for a service.
type ServiceOnCallUser struct {
	StepNumber int    `json:"step_number"`
	UserID     string `json:"user_id"`
	UserName   string `json:"user_name"`
}

// A Shift represents a duration a user is on-call.
// If truncated is true, then the End time does not represent
// the time the user stopped being on call, instead it indicates
// they were still on-call at that time.
type Shift struct {
	UserID    string               `json:"user_id"`
	Start     time.Time            `json:"start_time"`
	End       time.Time            `json:"end_time"`
	Truncated bool                 `json:"truncated"`
	Target    assignment.RawTarget `json:"target"`
}

// Store allows retrieving and calculating on-call information.
type Store struct {
	db *sql.DB

	onCallUsersSvc      *sql.Stmt
	onCallUsersSchedule *sql.Stmt
	schedOverrides      *sql.Stmt

	schedOnCall *sql.Stmt
	schedTZ     *sql.Stmt
	schedRot    *sql.Stmt
	rotParts    *sql.Stmt

	ruleStore  *rule.Store
	schedStore *schedule.Store

	histLim chan struct{}
}

// NewStore will create a new DB, preparing required statements using the provided context.
func NewStore(ctx context.Context, db *sql.DB, ruleStore *rule.Store, schedStore *schedule.Store) (*Store, error) {
	p := &util.Prepare{DB: db, Ctx: ctx}

	return &Store{
		db:         db,
		ruleStore:  ruleStore,
		schedStore: schedStore,

		histLim: make(chan struct{}, 3), // limit concurrent history queries to 3

		schedOverrides: p.P(`
			select
				start_time,
				end_time,
				add_user_id,
				remove_user_id
			from user_overrides
			where
				tgt_schedule_id = $1 and
				(NOT $4::boolean OR end_time > now()) and
				($2, $3) OVERLAPS(start_time, end_time)
		`),

		onCallUsersSvc: p.P(`
			select step.step_number, oc.user_id, u.name as user_name
			from services svc
			join escalation_policies ep on ep.id = svc.escalation_policy_id and ep.organization_id = svc.organization_id
			join escalation_policy_steps step on step.escalation_policy_id = ep.id
			join ep_step_on_call_users oc on oc.ep_step_id = step.id and oc.end_time isnull
			join users u on oc.user_id = u.id
			join (` + organization.CurrentEscalationStepStaffingQuery + `) current_staffing on
				current_staffing.step_id = step.id and current_staffing.user_id = oc.user_id
			where svc.id = $2
			order by step.step_number, oc.start_time
		`),
		onCallUsersSchedule: p.P(`
			SELECT u.id, u.name
			FROM schedules sched
			JOIN (` + organization.CurrentUserOrganizationsQuery + `) affiliation ON
				affiliation.effective_organization_id = sched.organization_id
			JOIN users u ON u.id = affiliation.id
			WHERE sched.id = $1 AND u.id = ANY($2::uuid[])
		`),
		schedOnCall: p.P(`
			select
				user_id,
				start_time,
				end_time
			from schedule_on_call_users
			where
				schedule_id = $1 and
				tstzrange($2, $3) && tstzrange(start_time, end_time) and
				(end_time isnull or (end_time - start_time) > '1 minute'::interval)
		`),
		schedTZ: p.P(`select time_zone, now() from schedules where id = $1`),
		schedRot: p.P(`
			select distinct
				rot.id,
				rot.type,
				rot.start_time,
				rot.shift_length,
				rot.time_zone,
				state.position,
				state.shift_start
			from schedule_rules rule
			join schedules sched on sched.id = rule.schedule_id
			join rotations rot on rot.id = rule.tgt_rotation_id and rot.organization_id = sched.organization_id
			join rotation_state state on state.rotation_id = rule.tgt_rotation_id
			where rule.schedule_id = $1 and rule.tgt_rotation_id notnull
		`),
		rotParts: p.P(`
			select
				rotation_id,
				user_id
			from rotation_participants
			where rotation_id = any($1)
			order by
				rotation_id,
				position
		`),
	}, p.Err
}

// OnCallUsersByService will return the current set of users who are on-call for the given service.
func (s *Store) OnCallUsersByService(ctx context.Context, serviceID string) ([]ServiceOnCallUser, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return nil, err
	}
	id, err := validate.ParseUUID("ServiceID", serviceID)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "service on-call roster", tx)
	rosters, err := schedulemanager.ResolveEscalationScheduleRosters(ctx, tx, schedulemanager.EscalationRosterScope{
		ServiceID: uuid.NullUUID{UUID: id, Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("resolve current escalation schedule rosters: %w", err)
	}
	rows, err := tx.StmtContext(ctx, s.onCallUsersSvc).QueryContext(ctx, rosters, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var onCall []ServiceOnCallUser
	for rows.Next() {
		var u ServiceOnCallUser
		err = rows.Scan(&u.StepNumber, &u.UserID, &u.UserName)
		if err != nil {
			return nil, err
		}
		onCall = append(onCall, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return onCall, tx.Commit()
}

func (s *Store) OnCallUsersBySchedule(ctx context.Context, scheduleID string) ([]ScheduleOnCallUser, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return nil, err
	}
	id, err := validate.ParseUUID("ScheduleID", scheduleID)
	if err != nil {
		return nil, err
	}
	// Materialization can lag behind committed staffing and relationship changes.
	// Resolve the current sources and affiliation before exposing names to a sender.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "schedule notification roster", tx)
	userIDs, err := schedulemanager.ResolveRoster(ctx, tx, id)
	if err != nil {
		return nil, fmt.Errorf("resolve current on-call roster: %w", err)
	}
	rows, err := tx.StmtContext(ctx, s.onCallUsersSchedule).QueryContext(ctx, id, sqlutil.UUIDArray(userIDs))
	if err != nil {
		return nil, fmt.Errorf("fetch on-call users for schedule '%s': %w", scheduleID, err)
	}
	defer rows.Close()

	var result []ScheduleOnCallUser
	for rows.Next() {
		var u ScheduleOnCallUser
		err = rows.Scan(&u.ID, &u.Name)
		if err != nil {
			return nil, fmt.Errorf("scan on-call user entry #%d for schedule '%s': %w", len(result), scheduleID, err)
		}

		result = append(result, u)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return result, tx.Commit()
}

// HistoryBySchedule will return the list of shifts that overlap the start and end time for the given schedule.
func (s *Store) HistoryBySchedule(ctx context.Context, scheduleID string, start, end time.Time) ([]Shift, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return nil, err
	}
	err = validate.UUID("ScheduleID", scheduleID)
	if err != nil {
		return nil, err
	}

	// Since this operation is expensive, and holds open a transaction for a long time,
	// for several queries, we limit the number of concurrent operations to prevent
	// exhausting the database connection pool.
	select {
	case s.histLim <- struct{}{}:
		defer func() { <-s.histLim }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{
		ReadOnly:  true,
		Isolation: sql.LevelRepeatableRead,
	})
	if err != nil {
		return nil, errors.Wrap(err, "begin transaction")
	}
	defer sqlutil.Rollback(ctx, "oncall: fetch schedule history", tx)

	timeline, err := s.loadScheduleTimeline(ctx, tx, scheduleID, start, end, true)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, errors.Wrap(err, "commit tx")
	}
	return timeline.CalculateShifts(start, end), nil
}

// DirectoryForecast uses the shared Calendar inputs in the caller's fixed
// snapshot and calculates future intervals using exact source boundaries.
func (s *Store) DirectoryForecast(ctx context.Context, tx *sql.Tx, scheduleID string, dayStart, end time.Time) ([]Shift, error) {
	timeline, err := s.loadScheduleTimeline(ctx, tx, scheduleID, dayStart, end, false)
	if err != nil {
		return nil, err
	}
	return timeline.forecast(dayStart, end), nil
}

func (s *Store) loadScheduleTimeline(ctx context.Context, tx *sql.Tx, scheduleID string, start, end time.Time, historical bool) (*state, error) {
	var schedTZ string
	var now time.Time
	err := tx.StmtContext(ctx, s.schedTZ).QueryRowContext(ctx, scheduleID).Scan(&schedTZ, &now)
	if err != nil {
		return nil, errors.Wrap(err, "lookup schedule time zone")
	}

	rows, err := tx.StmtContext(ctx, s.schedRot).QueryContext(ctx, scheduleID)
	if err != nil {
		return nil, errors.Wrap(err, "lookup schedule rotations")
	}
	defer rows.Close()
	rots := make(map[string]*ResolvedRotation)
	var rotIDs []string
	for rows.Next() {
		var rot ResolvedRotation
		var rotTZ string
		err = rows.Scan(&rot.ID, &rot.Type, &rot.Start, &rot.ShiftLength, &rotTZ, &rot.CurrentIndex, &rot.CurrentStart)
		if err != nil {
			return nil, errors.Wrap(err, "scan rotation info")
		}
		loc, err := util.LoadLocation(rotTZ)
		if err != nil {
			return nil, errors.Wrap(err, "load time zone info")
		}
		rot.Start = rot.Start.In(loc)
		rots[rot.ID] = &rot
		rotIDs = append(rotIDs, rot.ID)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.StmtContext(ctx, s.rotParts).QueryContext(ctx, sqlutil.UUIDArray(rotIDs))
	if err != nil {
		return nil, errors.Wrap(err, "lookup rotation participants")
	}
	defer rows.Close()
	for rows.Next() {
		var rotID, userID string
		err = rows.Scan(&rotID, &userID)
		if err != nil {
			return nil, errors.Wrap(err, "scan rotation participant info")
		}
		rot := rots[rotID]
		if !historical && len(rot.Users) >= 256 {
			return nil, errors.New("directory rotation participant limit exceeded")
		}
		rot.Users = append(rot.Users, userID)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	rawRules, err := s.ruleStore.FindAllTx(ctx, tx, scheduleID)
	if err != nil {
		return nil, errors.Wrap(err, "lookup schedule rules")
	}

	if !historical && len(rawRules) > 128 {
		return nil, errors.New("directory schedule rule limit exceeded")
	}
	var rules []ResolvedRule
	for _, r := range rawRules {
		if r.Target.TargetType() == assignment.TargetTypeRotation {
			rotation := rots[r.Target.TargetID()]
			if rotation == nil {
				if !historical {
					return nil, errors.New("directory rotation source unavailable")
				}
				continue
			}
			rules = append(rules, ResolvedRule{
				Rule:     r,
				Rotation: rotation,
			})
		} else {
			rules = append(rules, ResolvedRule{Rule: r})
		}
	}

	var userHistory []Shift
	if historical {
		rows, err = tx.StmtContext(ctx, s.schedOnCall).QueryContext(ctx, scheduleID, start, end)
		if err != nil {
			return nil, errors.Wrap(err, "lookup on-call history")
		}
		defer rows.Close()
		for rows.Next() {
			var s Shift
			var end sqlutil.NullTime
			err = rows.Scan(&s.UserID, &s.Start, &end)
			if err != nil {
				return nil, errors.Wrap(err, "scan on-call history info")
			}
			s.End = end.Time
			userHistory = append(userHistory, s)
		}
	}

	rows, err = tx.StmtContext(ctx, s.schedOverrides).QueryContext(ctx, scheduleID, start, end, historical)
	if err != nil {
		return nil, errors.Wrap(err, "lookup overrides")
	}
	defer rows.Close()
	var overrides []override.UserOverride
	for rows.Next() {
		var add, rem sql.NullString
		var ov override.UserOverride
		err = rows.Scan(&ov.Start, &ov.End, &add, &rem)
		if err != nil {
			return nil, errors.Wrap(err, "scan override info")
		}
		ov.AddUserID = add.String
		ov.RemoveUserID = rem.String
		if !historical && len(overrides) >= 256 {
			return nil, errors.New("directory override limit exceeded")
		}
		overrides = append(overrides, ov)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	id, err := uuid.Parse(scheduleID)
	if err != nil {
		return nil, errors.Wrap(err, "parse schedule ID")
	}
	var tempScheds []schedule.TemporarySchedule
	if historical {
		tempScheds, err = s.schedStore.TemporarySchedules(ctx, tx, id)
	} else {
		tempScheds, err = s.schedStore.TemporarySchedulesInSnapshot(ctx, tx, id, start, end)
	}
	if err != nil {
		return nil, errors.Wrap(err, "lookup temporary schedules")
	}

	tz, err := util.LoadLocation(schedTZ)
	if err != nil {
		return nil, errors.Wrap(err, "load time zone info")
	}
	return &state{rules: rules, overrides: overrides, history: userHistory, now: now, loc: tz, tempScheds: tempScheds}, nil
}
