package graphqlapp

import (
	context "context"
	"database/sql"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/config"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/label"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/schedule/rotation"
	"github.com/target/goalert/schedule/updateaudit"
	"github.com/target/goalert/search"
	"github.com/target/goalert/user"
	"github.com/target/goalert/util"
	"github.com/target/goalert/util/timeutil"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"

	"github.com/pkg/errors"
)

type Rotation App

func (a *App) Rotation() graphql2.RotationResolver { return (*Rotation)(a) }

func (q *Query) Rotation(ctx context.Context, id string) (*rotation.Rotation, error) {
	return (*App)(q).FindOneRotation(ctx, id)
}

func (m *Mutation) CreateRotation(ctx context.Context, input graphql2.CreateRotationInput) (result *rotation.Rotation, err error) {
	plan := newRootCreatePlan(ctx, m.DB, "rotation")
	defer func() { err = plan.finish(err) }()
	if config.LabelsDisabled() && len(input.Labels) != 0 {
		return nil, label.ErrDisabled
	}

	organizationID, err := plan.scope(input.TargetOrganizationID, input.Favorite)
	if err != nil {
		return nil, err
	}

	loc, err := util.LoadLocation(input.TimeZone)
	if err != nil {
		return nil, validation.NewFieldError("TimeZone", err.Error())
	}
	err = plan.withTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		rot := &rotation.Rotation{
			OrganizationID: *organizationID,
			Name:           input.Name,
			Type:           input.Type,
			Start:          input.Start.In(loc),
		}
		if input.Description != nil {
			rot.Description = *input.Description
		}
		if input.ShiftLength != nil {
			rot.ShiftLength = *input.ShiftLength
		}

		result, err = m.RotationStore.CreateRotationTx(ctx, tx, rot)
		if err != nil {
			return err
		}

		if input.Favorite != nil && *input.Favorite {
			err = m.setCreateFavorite(ctx, tx, assignment.RotationTarget(result.ID))
			if err != nil {
				return err
			}
		}

		if input.UserIDs != nil {
			if err := m.validateRotationUsers(ctx, tx, result.OrganizationID, input.UserIDs); err != nil {
				return err
			}
			err := m.RotationStore.AddRotationUsersTx(ctx, tx, result.ID, input.UserIDs)
			if err != nil {
				return err
			}
		}

		for i, lbl := range input.Labels {
			lbl.Target = &assignment.RawTarget{Type: assignment.TargetTypeRotation, ID: result.ID}
			_, err = m.SetLabel(ctx, lbl)
			if err != nil {
				return validation.AddPrefix("labels["+strconv.Itoa(i)+"].", err)
			}
		}
		return err
	}, func() string { return result.ID })

	return result, err
}

func (r *Rotation) TimeZone(ctx context.Context, rot *rotation.Rotation) (string, error) {
	return rot.Start.Location().String(), nil
}

func (r *Rotation) Labels(ctx context.Context, raw *rotation.Rotation) ([]label.Label, error) {
	if config.LabelsDisabled() {
		return []label.Label{}, nil
	}

	return r.LabelStore.FindAllByTarget(ctx, r.DB, assignment.RotationTarget(raw.ID))
}

func (r *Rotation) IsFavorite(ctx context.Context, rot *rotation.Rotation) (bool, error) {
	return rot.IsUserFavorite(), nil
}

func (r *Rotation) NextHandoffTimes(ctx context.Context, rot *rotation.Rotation, num *int) ([]time.Time, error) {
	var n int
	if num != nil {
		n = *num
	} else {
		count, err := r.RotationStore.FindParticipantCount(ctx, rot.ID)
		if err != nil {
			return nil, errors.Wrap(err, "retrieving participant count")
		}
		if count > 50 {
			// setting to max limit for validation
			n = 50
		} else {
			n = count
		}
	}

	err := validate.Range("num", n, 0, 50)
	if err != nil {
		return nil, err
	}

	s, err := r.RotationStore.State(ctx, rot.ID)
	if errors.Is(err, rotation.ErrNoState) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	result := make([]time.Time, n)
	t := s.ShiftStart
	for i := range result {
		t = rot.EndTime(t)
		result[i] = t
	}

	return result, nil
}

func (r *Rotation) UserIDs(ctx context.Context, rot *rotation.Rotation) ([]string, error) {
	parts, err := r.RotationStore.FindAllParticipants(ctx, rot.ID)
	if err != nil {
		return nil, err
	}

	ids := make([]string, len(parts))
	for i, p := range parts {
		ids[i] = p.Target.TargetID()
	}
	if _, err := executioncontext.CheckBusinessAuthority(ctx); err == nil {
		for _, id := range ids {
			if err := organization.NewStore(r.DB).ValidateUserOrganizationTx(ctx, nil, uuid.MustParse(id), rot.OrganizationID); err != nil {
				return nil, permission.NewAccessDenied("Rotation participant relationship is unavailable")
			}
		}
	}

	return ids, nil
}

func (r *Rotation) Users(ctx context.Context, rot *rotation.Rotation) ([]user.User, error) {
	userIDs, err := r.UserIDs(ctx, rot)
	if err != nil {
		return nil, err
	}

	users := make([]user.User, len(userIDs))
	errCh := make(chan error, len(userIDs))
	for i := range userIDs {
		// TODO: does this need to be bounded?
		// The max number = the max number of unique users in the current rotation,
		// which can be bounded by the config_limit participants_per_rotation (but isn't by default).
		go func(idx int) {
			u, err := (*App)(r).FindOneUser(ctx, userIDs[idx])
			if err == nil && u == nil {
				err = permission.NewAccessDenied("User profile is outside the authorized Organization")
			}
			if err == nil {
				users[idx] = *u
			}
			errCh <- err
		}(i)
	}

	// A sibling may still register a loader batch after an early error.
	// Join them all before the request starts closing the loaders.
	var first error
	for range userIDs {
		if err := <-errCh; first == nil {
			first = err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if first != nil {
		return nil, first
	}
	return users, nil
}

func (r *Rotation) ActiveUserIndex(ctx context.Context, obj *rotation.Rotation) (int, error) {
	s, err := r.RotationStore.State(ctx, obj.ID)
	if errors.Is(err, rotation.ErrNoState) {
		return -1, nil
	}
	if err != nil {
		return -1, err
	}
	return s.Position, err
}

func (q *Query) Rotations(ctx context.Context, opts *graphql2.RotationSearchOptions) (conn *graphql2.RotationConnection, err error) {
	var target *string
	if opts != nil {
		target = opts.TargetOrganizationID
	}
	organizationID, err := (*App)(q).rootListScope(ctx, target)
	if err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &graphql2.RotationSearchOptions{}
	}

	var searchOpts rotation.SearchOptions
	if organizationID != nil {
		searchOpts.OrganizationID = *organizationID
	}
	searchOpts.FavoritesUserID = permission.UserID(ctx)
	if opts.Search != nil {
		searchOpts.Search = *opts.Search
	}
	if opts.FavoritesFirst != nil {
		searchOpts.FavoritesFirst = *opts.FavoritesFirst
	}

	if opts.FavoritesOnly != nil {
		searchOpts.FavoritesOnly = *opts.FavoritesOnly
	}
	searchOpts.Omit = opts.Omit
	if opts.After != nil && *opts.After != "" {
		err = search.ParseCursor(*opts.After, &searchOpts)
		if err != nil {
			return nil, err
		}
	}
	if opts.First != nil {
		searchOpts.Limit = *opts.First
	}
	if searchOpts.Limit == 0 {
		searchOpts.Limit = 15
	}

	searchOpts.Limit++
	rots, err := q.RotationStore.Search(ctx, &searchOpts)
	if err != nil {
		return nil, err
	}
	conn = new(graphql2.RotationConnection)
	conn.PageInfo = &graphql2.PageInfo{}
	if len(rots) == searchOpts.Limit {
		rots = rots[:len(rots)-1]
		conn.PageInfo.HasNextPage = true
	}
	if len(rots) > 0 {
		last := rots[len(rots)-1]
		searchOpts.After.IsFavorite = last.IsUserFavorite()
		searchOpts.After.Name = last.Name

		cur, err := search.Cursor(searchOpts)
		if err != nil {
			return conn, err
		}
		conn.PageInfo.EndCursor = &cur
	}
	conn.Nodes = rots
	return conn, err
}

func (m *Mutation) validateRotationUsers(ctx context.Context, tx *sql.Tx, organizationID uuid.UUID, userIDs []string) error {
	// Validate the complete submitted list, including unchanged positions and
	// reorder-only requests. Do not deduplicate or change participant order.
	for i, value := range userIDs {
		id, err := validate.ParseUUID("UserIDs["+strconv.Itoa(i)+"]", value)
		if err != nil {
			return err
		}
		err = organization.NewStore(m.DB).ValidateUserOrganizationTx(ctx, tx, id, organizationID)
		if errors.Is(err, organization.ErrNotFound) {
			return validation.NewFieldError("UserIDs["+strconv.Itoa(i)+"]", "user does not exist")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *Mutation) updateRotationParticipants(ctx context.Context, tx *sql.Tx, rotationID string, userIDs []string, updateActive bool) (receipts []rotation.ParticipantDeleteReceipt, err error) {
	// Get current participants
	currentParticipants, err := m.RotationStore.FindAllParticipantsTx(ctx, tx, rotationID)
	if err != nil {
		return nil, err
	}

	var participantIDsToRemove []string

	for i, c := range currentParticipants {
		if i >= len(userIDs) {
			participantIDsToRemove = append(participantIDsToRemove, c.ID)
			continue
		}

		if c.Target.TargetID() == userIDs[i] {
			// nothing to update
			continue
		}

		// Update
		err = m.RotationStore.UpdateParticipantUserIDTx(ctx, tx, c.ID, userIDs[i])
		if err != nil {
			return nil, err
		}
	}

	if len(userIDs) > len(currentParticipants) {
		// Add users
		err = m.RotationStore.AddRotationUsersTx(ctx, tx, rotationID, userIDs[len(currentParticipants):])
		if err != nil {
			return nil, err
		}
	}

	if len(participantIDsToRemove) == 0 {
		return nil, nil
	}

	if len(userIDs) == 0 {
		// Delete rotation state if all users are going to be deleted as per new input
		err = m.RotationStore.DeleteStateTx(ctx, tx, rotationID)
		if err != nil {
			return nil, err
		}
	} else if updateActive {
		// get current active participant
		s, err := m.RotationStore.StateTx(ctx, tx, rotationID)
		if errors.Is(err, rotation.ErrNoState) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}

		// if currently active user is going to be deleted
		// then set to first user before we actually delete any users
		if s.Position >= len(userIDs) {
			err = m.RotationStore.SetActiveIndexTx(ctx, tx, rotationID, 0)
			if err != nil {
				return nil, err
			}
		}
	}

	receipts, err = m.RotationStore.DeleteRotationParticipantsReceiptTx(ctx, tx, participantIDsToRemove)
	if err != nil {
		return nil, err
	}
	return receipts, nil
}

func (m *Mutation) UpdateRotation(ctx context.Context, input graphql2.UpdateRotationInput) (res bool, err error) {
	inherited := hasInheritedContextTx(ctx)
	var event updateaudit.Event
	var conn *sql.Conn
	var tx *sql.Tx
	var commitAttempted, commitFinalized bool
	if inherited {
		rotationUpdateLegacyDiagnostic(ctx)
	} else {
		event = rotationUpdateAuditEvent(ctx, input)
		event.Outcome, event.Reason = "denied", "authority_denied"
		defer func() {
			if !commitAttempted && err == nil {
				event.Outcome, event.Reason = "tx_failed", "write_failed"
				err = errors.New("rotation.update transaction interrupted")
			}
			err = finishRotationUpdateAudit(ctx, m.DB, conn, tx, commitAttempted, commitFinalized, event, err)
			if err != nil {
				res = false
			}
		}()
	}
	organizationID, err := scheduleRotationManagementAuthority(ctx, scheduleRotationManagementUpdate)
	if err != nil {
		return false, err
	}
	update := func(ctx context.Context, tx *sql.Tx) error {
		event.Outcome, event.Reason = "validation_failed", "target_unavailable"
		organizationID, err = existingRootTargetOrganization(ctx, tx, assignment.TargetTypeRotation, input.ID)
		if err != nil {
			return err
		}
		result, err := m.RotationStore.FindRotationForUpdateTx(ctx, tx, input.ID, organizationID)
		if errors.Is(err, sql.ErrNoRows) {
			return validation.NewFieldError("id", "Rotation not found")
		}
		if err != nil {
			return err
		}
		if !inherited {
			// FindRotationForUpdateTx already holds EXCLUSIVE participant/state table
			// locks, then the actual scoped Rotation root FOR UPDATE, through Commit.
			event.TargetID, event.TargetOrganizationID = uuid.MustParse(result.ID), result.OrganizationID
			event.Before, err = updateaudit.CaptureRotation(ctx, tx, event.TargetID)
			if err != nil {
				event.Outcome, event.Reason = "tx_failed", "write_failed"
				return err
			}
		}
		event.Outcome, event.Reason = "validation_failed", "invalid_fields"
		needsSafety, err := m.rotationUpdateNeedsSafety(ctx, tx, input)
		if err != nil {
			return err
		}
		var safety updateAssessment
		if needsSafety {
			// The inherited owner cannot append/commit U04's durable witness.
			// Refuse before scalar writes, state changes or participant updates.
			if inherited {
				return previewUnavailable()
			}
			safety, err = (*App)(m).assessUpdate(ctx, tx, input, true)
			if err != nil {
				return err
			}
			ctx, err = safety.enforce(ctx, tx, m.PreviewSigner, input.Confirmation)
			if err != nil {
				return err
			}
		}
		update, err := rotationUpdateFields(result, input)
		if err != nil {
			return err
		}
		var receipts []rotation.ParticipantDeleteReceipt

		if update {
			err = m.RotationStore.UpdateRotationTx(ctx, tx, result, organizationID)
			if err != nil {
				return err
			}
		}

		if input.UserIDs != nil {
			if organizationID != nil {
				if err := m.validateRotationUsers(ctx, tx, result.OrganizationID, input.UserIDs); err != nil {
					return err
				}
			}
			receipts, err = m.updateRotationParticipants(ctx, tx, input.ID, input.UserIDs, input.ActiveUserIndex == nil)
			if err != nil {
				return err
			}
		}

		// Update active participant (in rotation state) if specified by input
		// This should be applicable regardless of whether or not 'UserIDs' as an input has been specified.
		if input.ActiveUserIndex != nil {
			err = m.RotationStore.SetActiveIndexTx(ctx, tx, input.ID, *input.ActiveUserIndex)
			if err != nil {
				return err
			}
		}

		if !inherited {
			event.After, err = updateaudit.CaptureRotation(ctx, tx, event.TargetID)
			if err != nil {
				event.Outcome, event.Reason = "tx_failed", "write_failed"
				return err
			}
			if needsSafety && len(safety.selected) > 0 {
				if err := safety.finishRotation(ctx, tx, input, event.After, receipts); err != nil {
					return err
				}
			}
			event.RotationRowWritten = update
			event.Outcome, event.Reason = "committed", "updated"
			if err := updateaudit.Append(ctx, tx, event); err != nil {
				event.Outcome, event.Reason = "tx_failed", "audit_write_failed"
				return err
			}
		}
		return nil
	}
	if inherited {
		err = withContextTx(ctx, m.DB, update)
		return err == nil, err
	}
	event.Outcome, event.Reason = "tx_failed", "begin_failed"
	conn, err = m.DB.Conn(ctx)
	if err != nil {
		return false, err
	}
	tx, err = conn.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	if err = update(ctx, tx); err != nil {
		return false, err
	}
	commitAttempted = true
	err, commitFinalized = commitServiceUpdate(ctx, tx)
	return err == nil, err
}

func (a *Query) CalcRotationHandoffTimes(ctx context.Context, input *graphql2.CalcRotationHandoffTimesInput) ([]time.Time, error) {
	err := validate.Range("count", input.Count, 0, 20)
	if err != nil {
		return nil, err
	}

	loc, err := util.LoadLocation(input.TimeZone)
	if err != nil {
		return nil, validation.NewFieldError("timeZone", err.Error())
	}

	if input.ShiftLength != nil && input.ShiftLengthHours != nil {
		return nil, validation.NewFieldError("shiftLength", "only one of (shiftLength, shiftLengthHours) is allowed")
	}

	rot := rotation.Rotation{
		Start: input.Handoff.In(loc),
	}
	switch {
	case input.ShiftLength != nil:
		err = setRotationShiftFromISO(&rot, input.ShiftLength)
		if err != nil {
			return nil, err
		}
	case input.ShiftLengthHours != nil:
		err = validate.Range("hours", *input.ShiftLengthHours, 0, 99999)
		if err != nil {
			return nil, err
		}
		rot.Type = rotation.TypeHourly
		rot.ShiftLength = *input.ShiftLengthHours
	default:
		return nil, validation.NewFieldError("shiftLength", "must be specified")
	}

	t := time.Now()
	if input.From != nil {
		t = input.From.In(loc)
	}

	var result []time.Time
	for len(result) < input.Count {
		t = rot.EndTime(t)
		result = append(result, t)
	}

	return result, nil
}

// getRotationFromISO determines the rotation type based on the given ISODuration. An error is given if the unsupported year field or multiple non-zero fields are given.
func setRotationShiftFromISO(rot *rotation.Rotation, dur *timeutil.ISODuration) error {
	// validate only one time field (year, month, days, timepart) is non-zero
	nonZeroFields := 0

	if dur.YearPart > 0 {
		// These validation errors are only possible from direct api calls,
		// thus using ISO standard terminology "designator" to match the spec.
		return validation.NewFieldError("shiftLength", "year designator not allowed")
	}

	if dur.MonthPart > 0 {
		rot.Type = rotation.TypeMonthly
		rot.ShiftLength = dur.MonthPart
		nonZeroFields++
	}
	if dur.WeekPart > 0 {
		rot.Type = rotation.TypeWeekly
		rot.ShiftLength = dur.WeekPart
		nonZeroFields++
	}
	if dur.DayPart > 0 {
		rot.Type = rotation.TypeDaily
		rot.ShiftLength = dur.DayPart
		nonZeroFields++
	}
	if dur.HourPart > 0 {
		rot.Type = rotation.TypeHourly
		rot.ShiftLength = dur.HourPart
		nonZeroFields++
	}

	if nonZeroFields == 0 {
		return validation.NewFieldError("shiftLength", "must not be zero")
	}
	if nonZeroFields > 1 {
		// Same as above, this error is only possible from direct api calls.
		return validation.NewFieldError("shiftLength", "only one of (M, W, D, H) is allowed")
	}

	return nil
}
