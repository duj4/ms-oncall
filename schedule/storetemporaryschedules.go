package schedule

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/user"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

// FixedShiftsPerTemporaryScheduleLimit is the maximum number of shifts that can be configured for a single TemporarySchedule at a time.
const FixedShiftsPerTemporaryScheduleLimit = 150

// TemporarySchedules will return the current set for the provided scheduleID.
func (store *Store) TemporarySchedules(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID) ([]TemporarySchedule, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return nil, err
	}

	data, err := store.scheduleData(ctx, tx, scheduleID)
	if err != nil {
		return nil, err
	}

	check, err := store.usr.UserExists(ctx)
	if err != nil {
		return nil, err
	}

	// omit shifts for non-existent users
	for i, tmp := range data.V1.TemporarySchedules {
		shifts := tmp.Shifts[:0]
		for _, shift := range tmp.Shifts {
			if !check.UserExistsString(shift.UserID) {
				continue
			}
			shifts = append(shifts, shift)
		}
		tmp.Shifts = shifts
		data.V1.TemporarySchedules[i] = tmp
	}

	data.V1.TemporarySchedules = MergeTemporarySchedules(data.V1.TemporarySchedules)

	return data.V1.TemporarySchedules, nil
}

// TemporarySchedulesInSnapshot returns the normalized temporary coverage
// from the caller's transaction. The Directory checks user affiliation
// against the same snapshot after calculating the eligible intervals.
func (store *Store) TemporarySchedulesInSnapshot(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, start, end time.Time) ([]TemporarySchedule, error) {
	if err := permission.LimitCheckAny(ctx, permission.User); err != nil {
		return nil, err
	}
	data, err := store.scheduleData(ctx, tx, scheduleID)
	if err != nil {
		return nil, err
	}
	selected := make([]TemporarySchedule, 0)
	shifts := 0
	for _, span := range data.V1.TemporarySchedules {
		if !span.Start.Before(end) || !span.End.After(start) {
			continue
		}
		shifts += len(span.Shifts)
		if len(selected) >= 256 || shifts > 2048 {
			return nil, errors.New("directory temporary schedule limit exceeded")
		}
		selected = append(selected, span)
	}
	return MergeTemporarySchedules(selected), nil
}

func validateFuture(fieldName string, t time.Time) error {
	return validateFutureAt(fieldName, t, time.Now())
}

func validateFutureAt(fieldName string, t, now time.Time) error {
	if t.Sub(now) > 5*time.Minute {
		return nil
	}
	return validation.NewFieldError(fieldName, "must be at least 5 min the future")
}

// SetTemporarySchedule will cause the schedule to use only, and exactly, the provided set of shifts between the provided start and end times.
func (store *Store) SetTemporarySchedule(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, temp TemporarySchedule) error {
	return store.SetTemporaryScheduleScoped(ctx, tx, scheduleID, temp, nil)
}

// SetTemporaryScheduleScoped sets shifts after authorizing the parent Schedule's Organization.
// A nil organizationID retains the unscoped compatibility behavior.
func (store *Store) SetTemporaryScheduleScoped(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, temp TemporarySchedule, organizationID *uuid.UUID) error {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return err
	}

	var check user.ExistanceChecker
	if organizationID == nil {
		check, err = store.usr.UserExists(ctx)
		if err != nil {
			return err
		}
	}

	newTemp, err := temp.Normalize(check)
	if err != nil {
		return err
	}

	return store.updateTemporaryData(ctx, tx, scheduleID, organizationID, TemporaryUpdate{Operation: "setTemporarySchedule", Mode: "set", Temporary: *newTemp})
}

// SetClearTemporarySchedules works like SetTemporarySchedule after clearing out any existing TemporarySchedules between clearStart and clearEnd.
func (store *Store) SetClearTemporarySchedule(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, temp TemporarySchedule, clearStart, clearEnd time.Time) error {
	return store.SetClearTemporaryScheduleScoped(ctx, tx, scheduleID, temp, clearStart, clearEnd, nil)
}

// SetClearTemporaryScheduleScoped clears and sets shifts after authorizing the parent Schedule's Organization.
// A nil organizationID retains the unscoped compatibility behavior.
func (store *Store) SetClearTemporaryScheduleScoped(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, temp TemporarySchedule, clearStart, clearEnd time.Time, organizationID *uuid.UUID) error {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return err
	}

	var check user.ExistanceChecker
	if organizationID == nil {
		check, err = store.usr.UserExists(ctx)
		if err != nil {
			return err
		}
	}

	newTemp, err := temp.Normalize(check)
	if err != nil {
		return err
	}

	err = validateTimeRange("Clear", clearStart, clearEnd)
	if err != nil {
		return err
	}

	now := time.Now()
	if clearStart.Before(now) {
		clearStart = now
	}

	return store.updateTemporaryData(ctx, tx, scheduleID, organizationID, TemporaryUpdate{Operation: "setTemporarySchedule", Mode: "set_clear", Temporary: *newTemp, ClearStart: clearStart, ClearEnd: clearEnd})
}

// ClearTemporarySchedules will clear out (or split, if needed) any defined TemporarySchedules that exist between the start and end time.
func (store *Store) ClearTemporarySchedules(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, start, end time.Time) error {
	return store.ClearTemporarySchedulesScoped(ctx, tx, scheduleID, start, end, nil)
}

// ClearTemporarySchedulesScoped clears shifts after authorizing the parent Schedule's Organization.
// A nil organizationID retains the unscoped compatibility behavior.
func (store *Store) ClearTemporarySchedulesScoped(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, start, end time.Time, organizationID *uuid.UUID) error {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return err
	}

	err = validate.Many(
		validateFuture("End", end),
		validateTimeRange("", start, end),
	)
	if err != nil {
		return err
	}
	if time.Since(start) > 0 {
		start = time.Now()
	}

	return store.updateTemporaryData(ctx, tx, scheduleID, organizationID, TemporaryUpdate{Operation: "clearTemporarySchedules", Mode: "clear", ClearStart: start, ClearEnd: end})
}

func (store *Store) validateTemporaryScheduleUsers(ctx context.Context, tx *sql.Tx, scheduleID uuid.UUID, scope *uuid.UUID, temp *TemporarySchedule) error {
	if scope == nil {
		return nil // The complete final envelope is checked under locks by updateScheduleData.
	}
	// updateScheduleData has already authorized this parent, before touching
	// schedule_data. Read its actual Organization in the same transaction.
	var parentOrganizationID uuid.UUID
	err := tx.QueryRowContext(ctx, `SELECT organization_id FROM schedules WHERE id=$1 AND organization_id=$2`, scheduleID, *scope).Scan(&parentOrganizationID)
	if errors.Is(err, sql.ErrNoRows) {
		return validation.NewFieldError("ScheduleID", "schedule does not exist")
	}
	if err != nil {
		return err
	}
	for i, shift := range temp.Shifts {
		// Normalize has checked syntax and trimmed elapsed shifts. Only the
		// resulting newly persisted relationships need an affiliation.
		err := organization.NewStore(store.db).ValidateUserOrganizationTx(ctx, tx, uuid.MustParse(shift.UserID), parentOrganizationID)
		if errors.Is(err, organization.ErrNotFound) {
			return validation.NewFieldError(fmt.Sprintf("Shifts[%d].UserID", i), "user does not exist")
		}
		if err != nil {
			return err
		}
	}
	return nil
}
