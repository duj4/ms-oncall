package graphqlapp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"time"

	ds "github.com/target/goalert/deletionsafety"
	"github.com/target/goalert/internal/updateguard"

	"github.com/google/uuid"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/config"
	"github.com/target/goalert/escalation"
	epaudit "github.com/target/goalert/escalation/deleteaudit"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/label"
	"github.com/target/goalert/notice"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/schedule/rotation"
	"github.com/target/goalert/search"
	"github.com/target/goalert/user"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

type (
	EscalationPolicy                App
	EscalationPolicyStep            App
	CreateEscalationPolicyStepInput App
	UpdateEscalationPolicyStepInput App
)

func (a *App) EscalationPolicy() graphql2.EscalationPolicyResolver { return (*EscalationPolicy)(a) }
func (a *App) EscalationPolicyStep() graphql2.EscalationPolicyStepResolver {
	return (*EscalationPolicyStep)(a)
}

func (a *App) CreateEscalationPolicyStepInput() graphql2.CreateEscalationPolicyStepInputResolver {
	return (*CreateEscalationPolicyStepInput)(a)
}

func (a *CreateEscalationPolicyStepInput) Targets(ctx context.Context, input *graphql2.CreateEscalationPolicyStepInput, targets []assignment.RawTarget) error {
	input.Actions = make([]gadb.DestV1, len(targets))
	for i, tgt := range targets {
		var err error
		input.Actions[i], err = (*App)(a).CompatTargetToDest(ctx, tgt)
		if err != nil {
			return validation.NewFieldError(fmt.Sprintf("Targets[%d]", i), err.Error())
		}
	}

	return nil
}

func (a *App) UpdateEscalationPolicyStepInput() graphql2.UpdateEscalationPolicyStepInputResolver {
	return (*UpdateEscalationPolicyStepInput)(a)
}

func (a *UpdateEscalationPolicyStepInput) Targets(ctx context.Context, input *graphql2.UpdateEscalationPolicyStepInput, targets []assignment.RawTarget) error {
	input.Actions = make([]gadb.DestV1, len(targets))
	for i, tgt := range targets {
		var err error
		input.Actions[i], err = (*App)(a).CompatTargetToDest(ctx, tgt)
		if err != nil {
			return validation.NewFieldError(fmt.Sprintf("Targets[%d]", i), err.Error())
		}
	}

	return nil
}

func contains(ids []string, id string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// validateEscalationPolicyActionTargetTx checks only the current action after
// source authorization. Call it in request order to preserve earlier errors.
func (m *Mutation) validateEscalationPolicyActionTargetTx(ctx context.Context, tx *sql.Tx, action gadb.DestV1, organizationID *uuid.UUID) error {
	if organizationID == nil {
		return nil
	}
	var targetID string
	switch action.Type {
	case user.DestTypeUser:
		targetID = action.Arg(user.FieldUserID)
	case schedule.DestTypeSchedule:
		targetID = action.Arg(schedule.FieldScheduleID)
	case rotation.DestTypeRotation:
		targetID = action.Arg(rotation.FieldRotationID)
	default:
		return nil
	}
	// Match AddStepActionTx's malformed UUID validation before scoped lookup.
	id, err := validate.ParseUUID("ID", targetID)
	if err != nil {
		return err
	}
	// Target reads stay non-locking. FKs protect existence/deletion;
	// Schedule/Rotation ownership cannot change through ordinary CRUD.
	// User assignment is observed by the statement below; this does not
	// introduce an in-flight Organization-transfer fence.
	switch action.Type {
	case user.DestTypeUser:
		// Reuse the admission projection against this business transaction.
		// An ordinary same-Org Member is a valid destination; target admin
		// privilege never substitutes for its Normal Organization relationship.
		var target *organization.CurrentUserOrganization
		target, err = organization.NewStore(m.DB).FindCurrentUserOrganizationTx(ctx, tx, id)
		if errors.Is(err, organization.ErrNotFound) || (err == nil && target.OrganizationID != *organizationID) {
			err = sql.ErrNoRows
		}
	case schedule.DestTypeSchedule:
		var schedules []schedule.Schedule
		schedules, err = m.ScheduleStore.FindManyTx(ctx, tx, []string{id.String()}, organizationID)
		if err == nil && len(schedules) == 0 {
			err = sql.ErrNoRows
		}
	case rotation.DestTypeRotation:
		_, err = m.RotationStore.FindRotationTx(ctx, tx, id.String(), organizationID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return validation.NewFieldError("ID", "does not exist")
	}
	return err
}

func (m *Mutation) CreateEscalationPolicyStep(ctx context.Context, input graphql2.CreateEscalationPolicyStepInput) (step *escalation.Step, err error) {
	organizationID, err := epManagementAuthority(ctx, epManagementCreateStep)
	if err != nil {
		return nil, err
	}

	if input.Actions != nil {
		// validate delay so we return a new coded error (when using actions)
		err := validate.Range("input.delayMinutes", input.DelayMinutes, 1, 9000)
		if err != nil {
			addInputError(ctx, err)
			return nil, errAlreadySet
		}
	}
	if len(input.Actions) != 0 && input.NewRotation != nil {
		return nil, validate.Many(
			validation.NewFieldError("actions", "cannot be used with `newRotation`"),
			validation.NewFieldError("newRotation", "cannot be used with `targets`"),
		)
	}

	if len(input.Actions) != 0 && input.NewSchedule != nil {
		return nil, validate.Many(
			validation.NewFieldError("actions", "cannot be used with `newSchedule`"),
			validation.NewFieldError("newSchedule", "cannot be used with `targets`"),
		)
	}

	if input.NewSchedule != nil && input.NewRotation != nil {
		return nil, validate.Many(
			validation.NewFieldError("newSchedule", "cannot be used with `newRotation`"),
			validation.NewFieldError("newRotation", "cannot be used with `newSchedule`"),
		)
	}

	err = withProductAuditTx(ctx, m.DB, productaudit.StepCreate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		s := &escalation.Step{
			DelayMinutes: input.DelayMinutes,
			MultiAck:     input.MultiAck != nil && *input.MultiAck,
		}
		if input.EscalationPolicyID != nil {
			s.PolicyID = *input.EscalationPolicyID
		}

		if organizationID != nil {
			// Preserve CreateStepTx's permission and validation ordering before
			// resolving the parent. Authorization needs no parent mutation lock.
			if err := permission.LimitCheckAny(ctx, permission.Admin, permission.User); err != nil {
				return err
			}
			if _, err := s.Normalize(); err != nil {
				return err
			}
			organizationID, err = existingRootTargetOrganizationTx(ctx, tx, assignment.TargetTypeEscalationPolicy, s.PolicyID, false)
			if err != nil {
				return err
			}
			parent, err := m.PolicyStore.FindOnePolicyTx(ctx, tx, s.PolicyID, organizationID)
			if errors.Is(err, sql.ErrNoRows) {
				return validation.NewFieldError("EscalationPolicyID", "does not exist")
			}
			if err != nil {
				return err
			}
			target.failure = productaudit.Target{
				ParentID: uuid.MustParse(parent.ID), OrganizationID: parent.OrganizationID,
			}
		}
		if organizationID != nil {
			ctx = withCreationTarget(ctx, tx, *organizationID)
		}

		step, err = m.PolicyStore.CreateStepTx(ctx, tx, s)
		if err != nil {
			return err
		}

		target.ID = step.ID
		target.ParentID = uuid.MustParse(step.PolicyID)
		if err := tx.QueryRowContext(ctx, `SELECT organization_id FROM escalation_policies WHERE id=$1`, target.ParentID).Scan(&target.OrganizationID); err != nil {
			return err
		}

		if input.NewRotation != nil {
			childCtx := context.WithValue(ctx, rootCreateParentStepKey{}, rootCreateParentStep{id: step.ID, tx: tx})
			rot, err := m.CreateRotation(childCtx, *input.NewRotation)
			if err != nil {
				return validation.AddPrefix("newRotation.", err)
			}

			// Should add to escalation_policy_actions
			err = m.addAuditedStepAction(ctx, tx, step.ID, target.OrganizationID, rotation.DestFromID(rot.ID))
			if err != nil {
				return validation.AddPrefix("newRotation.", err)
			}
		}

		if input.NewSchedule != nil {
			childCtx := context.WithValue(ctx, rootCreateParentStepKey{}, rootCreateParentStep{id: step.ID, tx: tx})
			sched, err := m.CreateSchedule(childCtx, *input.NewSchedule)
			if err != nil {
				return validation.AddPrefix("newSchedule.", err)
			}

			// Should add to escalation_policy_actions
			err = m.addAuditedStepAction(ctx, tx, step.ID, target.OrganizationID, schedule.DestFromID(sched.ID))
			if err != nil {
				return validation.AddPrefix("newSchedule.", err)
			}
		}

		userID := permission.UserID(ctx)
		for i, action := range input.Actions {
			if action.Type == user.DestTypeUser && action.Arg(user.FieldUserID) == "__current_user" {
				action.SetArg(user.FieldUserID, userID)
			}
			if err := m.validateEscalationPolicyActionTargetTx(ctx, tx, action, organizationID); err != nil {
				return validation.AddPrefix("Actions["+strconv.Itoa(i)+"].", err)
			}
			err = m.addAuditedStepAction(ctx, tx, step.ID, target.OrganizationID, action)
			if err != nil {
				return validation.AddPrefix("Actions["+strconv.Itoa(i)+"].", err)
			}
		}

		return err
	})

	return step, err
}

func (m *Mutation) CreateEscalationPolicy(ctx context.Context, input graphql2.CreateEscalationPolicyInput) (pol *escalation.Policy, err error) {
	plan := newRootCreatePlan(ctx, m.DB, "escalation_policy")
	defer func() { err = plan.finish(err) }()
	if config.LabelsDisabled() && len(input.Labels) != 0 {
		return nil, label.ErrDisabled
	}

	organizationID, err := plan.scope(input.TargetOrganizationID, input.Favorite)
	if err != nil {
		return nil, err
	}

	err = plan.withTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		p := &escalation.Policy{
			OrganizationID: *organizationID,
			Name:           input.Name,
		}
		if input.Repeat != nil {
			p.Repeat = *input.Repeat
		}
		if input.Description != nil {
			p.Description = *input.Description
		}

		pol, err = m.PolicyStore.CreatePolicyTx(ctx, tx, p)
		if err != nil {
			return err
		}
		if input.Favorite != nil && *input.Favorite {
			err = m.setCreateFavorite(ctx, tx, assignment.EscalationPolicyTarget(pol.ID))
			if err != nil {
				return err
			}
		}

		for i, step := range input.Steps {
			if err := validateNestedParent("escalationPolicyID", step.EscalationPolicyID, pol.ID); err != nil {
				return err
			}
			step.EscalationPolicyID = &pol.ID
			_, err = m.CreateEscalationPolicyStep(ctx, step)
			if err != nil {
				return validation.AddPrefix("Steps["+strconv.Itoa(i)+"].", err)
			}
		}

		for i, lbl := range input.Labels {
			lbl.Target = &assignment.RawTarget{Type: assignment.TargetTypeEscalationPolicy, ID: pol.ID}
			_, err = m.SetLabel(ctx, lbl)
			if err != nil {
				return validation.AddPrefix("labels["+strconv.Itoa(i)+"].", err)
			}
		}

		return err
	}, func() string { return pol.ID })

	return pol, err
}

func (m *Mutation) UpdateEscalationPolicy(ctx context.Context, input graphql2.UpdateEscalationPolicyInput) (bool, error) {
	if input.StepIDs != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	inherited := hasInheritedContextTx(ctx)
	event := epUpdateAuditEvent(ctx, epaudit.PolicyUpdate)
	organizationID, err := epManagementAuthority(ctx, epManagementUpdate)
	if err != nil {
		if !hasInheritedContextTx(ctx) {
			err = finishEPUpdateAudit(ctx, m.DB, nil, nil, false, false, event, err)
		}
		return false, err
	}

	err = withEPUpdateAuditTx(ctx, m.DB, &event, func(ctx context.Context, tx *sql.Tx) error {
		// Match the frozen Step trigger's final lock mode before the EP row.
		// This is the existing single relation protocol, never the old global fence.
		if input.StepIDs != nil {
			if _, err := tx.ExecContext(ctx, `LOCK TABLE public.escalation_policy_steps IN EXCLUSIVE MODE NOWAIT`); err != nil {
				return previewUnavailable()
			}
		}
		event.Reason = "target_unavailable"
		organizationID, err = existingRootTargetOrganization(ctx, tx, assignment.TargetTypeEscalationPolicy, input.ID)
		if err != nil {
			return err
		}
		ep, err := m.PolicyStore.FindOnePolicyForUpdateTx(ctx, tx, input.ID, organizationID)
		if err != nil {
			return err
		}

		event.RootID, event.TargetOrganizationID, event.TargetOrgResolution = uuid.MustParse(ep.ID), ep.OrganizationID, "known_normal"
		event.Reason = "invalid_fields"
		var assessment updateAssessment
		needsSafety, err := m.policyUpdateNeedsSafety(ctx, tx, input)
		if err != nil {
			return err
		}
		if needsSafety {
			assessment, err = (*App)(m).assessUpdate(ctx, tx, input, true)
			if err != nil {
				return err
			}
			if inherited && len(assessment.removed) > 0 {
				return previewUnavailable()
			}
			ctx, err = assessment.enforce(ctx, tx, m.PreviewSigner, input.Confirmation)
			if err != nil {
				return err
			}
		}

		if input.Name != nil {
			ep.Name = *input.Name
		}

		if input.Description != nil {
			ep.Description = *input.Description
		}

		if input.Repeat != nil {
			ep.Repeat = *input.Repeat
		}

		err = m.PolicyStore.UpdatePolicyTx(ctx, tx, ep, organizationID)
		if err != nil {
			return err
		}

		if input.StepIDs != nil {
			// get current steps on policy
			steps, err := m.PolicyStore.FindAllStepsTx(ctx, tx, input.ID)
			if err != nil {
				return err
			}

			inputStepIDs, err := validate.ParseManyUUID("stepIDs", input.StepIDs, len(steps))
			if err != nil {
				return err
			}

			// get list of step ids
			var stepIDs []uuid.UUID
			for _, step := range steps {
				stepIDs = append(stepIDs, step.ID)
			}

			var deletedStepIDs []uuid.UUID
			for _, id := range stepIDs {
				if !slices.Contains(inputStepIDs, id) {
					deletedStepIDs = append(deletedStepIDs, id)
				}
			}
			if len(assessment.removed) > 0 {
				if err := assessment.recheck(ctx, tx); err != nil {
					return err
				}
			}
			actions, err := captureEPUpdateActions(ctx, tx, event, deletedStepIDs)
			if err != nil {
				return err
			}
			event.Effects = append(event.Effects, actions...)
			for _, effect := range actions {
				if effect.ResourceUUID == nil {
					return previewUnavailable()
				}
				if err := updateguard.Consume(ctx, tx, ds.Resource{Kind: ds.ResourceEscalationPolicyAction, ID: effect.ResourceUUID.String()}); err != nil {
					return err
				}
			}

			// delete existing id if not found in input steps slice
			for _, stepID := range stepIDs {
				if !slices.Contains(inputStepIDs, stepID) {
					receipt, err := m.PolicyStore.DeleteStepReceiptTx(ctx, tx, stepID)
					if err != nil {
						return err
					}
					if receipt.ID != stepID || receipt.EscalationPolicyID != event.RootID {
						return epaudit.ErrInvalid
					}
					event.Effects = append(event.Effects, epUpdateStepEffect(event, receipt))
				}
			}

			// loop through input steps to update order
			for i, stepID := range inputStepIDs {
				if !slices.Contains(stepIDs, stepID) {
					return validation.NewFieldError("steps["+strconv.Itoa(i)+"]", "uuid does not exist on policy")
				}

				err = m.PolicyStore.UpdateStepNumberTx(ctx, tx, stepID, i)
				if err != nil {
					return err
				}
			}
		}

		if len(event.Effects) != 0 {
			if err := verifyEPUpdateDeleted(ctx, tx, event); err != nil {
				return err
			}
			return assessment.finish(ctx, tx, event.Effects)
		}
		return err
	})

	return true, err
}

func (m *Mutation) UpdateEscalationPolicyStep(ctx context.Context, input graphql2.UpdateEscalationPolicyStepInput) (bool, error) {
	if input.Actions != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	inherited := hasInheritedContextTx(ctx)
	event := epUpdateAuditEvent(ctx, epaudit.StepUpdate)
	organizationID, err := epManagementAuthority(ctx, epManagementUpdate)
	if err != nil {
		if !hasInheritedContextTx(ctx) {
			err = finishEPUpdateAudit(ctx, m.DB, nil, nil, false, false, event, err)
		}
		return false, err
	}

	err = withEPUpdateAuditTx(ctx, m.DB, &event, func(ctx context.Context, tx *sql.Tx) error {
		event.Reason = "target_unavailable"
		organizationID, err = existingStepTargetOrganization(ctx, tx, input.ID)
		if err != nil {
			return err
		}
		step, err := m.PolicyStore.FindOneStepForUpdateTx(ctx, tx, input.ID, organizationID)
		if organizationID != nil && errors.Is(err, sql.ErrNoRows) {
			return validation.NewFieldError("EscalationPolicyStepID", "does not exist")
		}
		if err != nil {
			return err
		}

		// Read only closed persisted parent identities after the Step lock wait.
		// No EP lock is added to the existing standalone Step lock hierarchy.
		var parent, targetOrganization uuid.UUID
		if err := tx.QueryRowContext(ctx, `SELECT s.escalation_policy_id,p.organization_id FROM escalation_policy_steps s JOIN escalation_policies p ON p.id=s.escalation_policy_id WHERE s.id=$1`, step.ID).Scan(&parent, &targetOrganization); err != nil {
			return err
		}
		if parent.String() != step.PolicyID || organizationID != nil && targetOrganization != *organizationID {
			return sql.ErrNoRows
		}
		event.RootID, event.ParentPolicyID, event.TargetOrgResolution = step.ID, parent, "known_normal"
		event.TargetOrganizationID, event.Reason = targetOrganization, "invalid_fields"
		var assessment updateAssessment
		needsSafety, err := m.stepUpdateNeedsSafety(ctx, tx, input)
		if err != nil {
			return err
		}
		if needsSafety {
			assessment, err = (*App)(m).assessUpdate(ctx, tx, input, true)
			if err != nil {
				return err
			}
			if inherited && len(assessment.removed) > 0 {
				return previewUnavailable()
			}
			ctx, err = assessment.enforce(ctx, tx, m.PreviewSigner, input.Confirmation)
			if err != nil {
				return err
			}
		}

		// update delay if provided
		if input.DelayMinutes != nil {
			step.DelayMinutes = *input.DelayMinutes

			err = m.PolicyStore.UpdateStepDelayTx(ctx, tx, step.ID, step.DelayMinutes)
			if err != nil {
				return err
			}
		}

		// update multi-ack if provided
		if input.MultiAck != nil {
			step.MultiAck = *input.MultiAck

			err = m.PolicyStore.UpdateStepMultiAckTx(ctx, tx, step.ID, step.MultiAck)
			if err != nil {
				return err
			}
		}

		// update targets if provided
		if input.Actions != nil {
			// get current actions
			existing, err := m.PolicyStore.FindAllStepActionsTx(ctx, tx, step.ID)
			if err != nil {
				return err
			}

			if len(assessment.removed) > 0 {
				if err := assessment.recheck(ctx, tx); err != nil {
					return err
				}
			}

			// We need to delete first, in case we're at the current system limit, that way the total number never exceeds the limit (unless the user is trying to add more than the limit).
			for _, action := range existing {
				stillWanted := slices.ContainsFunc(input.Actions, func(a gadb.DestV1) bool {
					return reflect.DeepEqual(a, action)
				})
				if stillWanted {
					// leave it alone
					continue
				}

				receipts, err := m.PolicyStore.DeleteStepActionReceiptTx(ctx, tx, step.ID, action)
				if err != nil {
					return err
				}
				for _, receipt := range receipts {
					if receipt.EscalationPolicyStepID != step.ID {
						return epaudit.ErrInvalid
					}
					effect, err := epUpdateActionEffect(event, receipt, false)
					if err != nil {
						return err
					}
					event.Effects = append(event.Effects, effect)
					if len(event.Effects) > epaudit.MaxEffects {
						return epaudit.ErrCapacity
					}
				}
			}

			for _, action := range input.Actions {
				alreadyExists := slices.ContainsFunc(existing, func(e gadb.DestV1) bool {
					return reflect.DeepEqual(e, action)
				})
				// Retained targets belong to the requested final set too. Omitted
				// targets were removed above and need no target authorization.
				if err := m.validateEscalationPolicyActionTargetTx(ctx, tx, action, organizationID); err != nil {
					return err
				}
				if alreadyExists {
					// already exists, skip
					continue
				}

				err = m.addAuditedStepAction(ctx, tx, step.ID, event.TargetOrganizationID, action)
				if err != nil {
					return err
				}
			}

		}

		if len(assessment.removed) > 0 {
			return assessment.finish(ctx, tx, event.Effects)
		}
		return err
	})

	return true, err
}

func (a *EscalationPolicyStep) Actions(ctx context.Context, raw *escalation.Step) ([]gadb.DestV1, error) {
	policy, err := (*App)(a).FindOnePolicy(ctx, raw.PolicyID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, permission.NewAccessDenied("Step parent is unavailable")
	}
	actions, err := a.PolicyStore.FindAllStepActionsTx(ctx, nil, raw.ID)
	if err != nil {
		return nil, err
	}
	if _, err := executioncontext.CheckBusinessAuthority(ctx); err == nil {
		for _, action := range actions {
			if err := (*Mutation)(a).validateEscalationPolicyActionTargetTx(ctx, nil, action, &policy.OrganizationID); err != nil {
				return nil, err
			}
		}
	}
	return actions, nil
}

func (step *EscalationPolicyStep) Targets(ctx context.Context, raw *escalation.Step) ([]assignment.RawTarget, error) {
	act, err := step.Actions(ctx, raw)
	if err != nil {
		return nil, err
	}

	var targets []assignment.RawTarget
	for _, action := range act {
		tgt, err := CompatDestToTarget(action)
		if err != nil {
			return nil, err
		}

		targets = append(targets, tgt)
	}

	return targets, nil
}

func (step *EscalationPolicyStep) EscalationPolicy(ctx context.Context, raw *escalation.Step) (*escalation.Policy, error) {
	return (*App)(step).FindOnePolicy(ctx, raw.PolicyID)
}

func (step *EscalationPolicy) IsFavorite(ctx context.Context, raw *escalation.Policy) (bool, error) {
	return raw.IsUserFavorite(), nil
}

func (ep *EscalationPolicy) Labels(ctx context.Context, raw *escalation.Policy) ([]label.Label, error) {
	if config.LabelsDisabled() {
		return []label.Label{}, nil
	}

	return ep.LabelStore.FindAllByTarget(ctx, ep.DB, assignment.EscalationPolicyTarget(raw.ID))
}

func (ep *EscalationPolicy) Steps(ctx context.Context, raw *escalation.Policy) ([]escalation.Step, error) {
	return ep.PolicyStore.FindAllSteps(ctx, raw.ID)
}

func (ep *EscalationPolicy) Notices(ctx context.Context, raw *escalation.Policy) ([]notice.Notice, error) {
	return ep.NoticeStore.FindAllPolicyNotices(ctx, raw.ID)
}

func (ep *EscalationPolicy) AssignedTo(ctx context.Context, raw *escalation.Policy) ([]assignment.RawTarget, error) {
	organizationID, err := (*App)(ep).rootReadScope(ctx, assignment.TargetTypeEscalationPolicy, raw.ID)
	if err != nil {
		return nil, err
	}

	svcs, err := ep.ServiceStore.FindAllByEP(ctx, raw.ID, organizationID)
	if err != nil {
		return nil, err
	}

	var tgts []assignment.RawTarget
	for _, svc := range svcs {
		var tgt assignment.RawTarget
		tgt.ID = svc.ID
		tgt.Name = svc.Name
		tgt.Type = assignment.TargetTypeService
		tgts = append(tgts, tgt)
	}

	return tgts, nil
}

func (q *Query) EscalationPolicy(ctx context.Context, id string) (*escalation.Policy, error) {
	return (*App)(q).FindOnePolicy(ctx, id)
}

func (q *Query) EscalationPolicies(ctx context.Context, opts *graphql2.EscalationPolicySearchOptions) (conn *graphql2.EscalationPolicyConnection, err error) {
	if opts == nil {
		opts = &graphql2.EscalationPolicySearchOptions{}
	}

	var searchOpts escalation.SearchOptions
	organizationID, err := (*App)(q).rootListScope(ctx, opts.TargetOrganizationID)
	if err != nil {
		return nil, err
	}
	if organizationID != nil {
		searchOpts.OrganizationID = *organizationID
	}
	searchOpts.FavoritesUserID = permission.UserID(ctx)
	if opts.Search != nil {
		searchOpts.Search = *opts.Search
	}
	searchOpts.Omit = opts.Omit
	if opts.After != nil && *opts.After != "" {
		err = search.ParseCursor(*opts.After, &searchOpts)
		if err != nil {
			return nil, err
		}
	}
	if opts.FavoritesOnly != nil {
		searchOpts.FavoritesOnly = *opts.FavoritesOnly
	}
	if opts.FavoritesFirst != nil {
		searchOpts.FavoritesFirst = *opts.FavoritesFirst
	}
	if opts.First != nil {
		searchOpts.Limit = *opts.First
	}
	if searchOpts.Limit == 0 {
		searchOpts.Limit = 15
	}

	searchOpts.Limit++
	pols, err := q.PolicyStore.Search(ctx, &searchOpts)
	if err != nil {
		return nil, err
	}
	conn = new(graphql2.EscalationPolicyConnection)
	conn.PageInfo = &graphql2.PageInfo{}
	if len(pols) == searchOpts.Limit {
		pols = pols[:len(pols)-1]
		conn.PageInfo.HasNextPage = true
	}
	if len(pols) > 0 {
		last := pols[len(pols)-1]
		searchOpts.After.Name = last.Name

		cur, err := search.Cursor(searchOpts)
		if err != nil {
			return nil, err
		}
		conn.PageInfo.EndCursor = &cur
	}
	conn.Nodes = pols
	return conn, err
}
