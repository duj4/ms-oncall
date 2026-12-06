package graphqlapp

import (
	context "context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/target/goalert/assignment"
	"github.com/target/goalert/expflag"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	guard "github.com/target/goalert/internal/deletionguard"
	"github.com/target/goalert/keyring"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/retry"
	"github.com/target/goalert/schedule"
	sraudit "github.com/target/goalert/schedule/deleteaudit"
	"github.com/target/goalert/user"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/target/goalert/escalation"
)

type Mutation App

func (a *App) Mutation() graphql2.MutationResolver { return deletionMutationResolver{(*Mutation)(a)} }

func (a *Mutation) ReEncryptKeyringsAndConfig(ctx context.Context) (bool, error) {
	err := permission.LimitCheckAny(ctx, permission.Admin)
	if err != nil {
		return false, err
	}

	err = keyring.ReEncryptAll(ctx, a.DB, a.EncryptionKeys)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (a *Mutation) SendSignal(ctx context.Context, input graphql2.SendSignalInput) (bool, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return false, err
	}

	if !expflag.ContextHas(ctx, expflag.UnivKeys) {
		return false, errors.New("feature not enabled")
	}

	svcID, err := validate.ParseUUID("ServiceID", input.ServiceID)
	if err != nil {
		return false, err
	}

	organizationID, err := rootStoreOrganizationID(ctx)
	if err != nil {
		return false, err
	}
	if organizationID != nil {
		// A Service ID is only a locator. Authorize before MapDestToID,
		// which already writes notification-channel destination state.
		if _, err := a.ServiceStore.FindOne(ctx, input.ServiceID, organizationID); err != nil {
			return false, err
		}
	}

	destID, err := a.NCStore.MapDestToID(ctx, a.DB, *input.Dest)
	if err != nil {
		return false, err
	}

	data, err := json.Marshal(input.Params)
	if err != nil {
		return false, err
	}

	err = gadb.New(a.DB).IntKeyInsertSignalMessage(ctx, gadb.IntKeyInsertSignalMessageParams{
		DestID:    destID,
		ServiceID: svcID,
		Params:    data,
	})
	if err != nil {
		return false, err
	}

	return true, nil
}

func (a *Mutation) SetFavorite(ctx context.Context, input graphql2.SetFavoriteInput) (bool, error) {
	operation := productaudit.FavoriteUnset
	change := a.FavoriteStore.UnsetReceipt
	if input.Favorite {
		operation = productaudit.FavoriteSet
		change = a.FavoriteStore.SetReceipt
	}

	err := withProductAuditTx(ctx, a.DB, operation, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		owner := permission.UserID(ctx)
		id, err := change(ctx, tx, owner, input.Target)
		if err != nil {
			return err
		}
		if id == 0 {
			target.NoChange = true
			return nil
		}
		identity, err := favoriteAuditTarget(ctx, tx, input.Target, owner, id)
		if err != nil {
			return err
		}
		target.existing(identity)
		target.failure.SequenceID = 0 // The attempted relationship change did not commit.
		return nil
	})
	return err == nil, err
}

func (a *Mutation) LinkAccount(ctx context.Context, token string) (bool, error) {
	if err := permission.CheckCredentialIssuer(ctx); err != nil {
		return false, err
	}
	err := a.AuthLinkStore.LinkAccount(ctx, token)
	return err == nil, err
}

func (a *Mutation) SetScheduleOnCallNotificationRules(ctx context.Context, input graphql2.SetScheduleOnCallNotificationRulesInput) (bool, error) {
	return a.executeOnCallJSON(ctx, input)
}

func (a *Mutation) SetTemporarySchedule(ctx context.Context, input graphql2.SetTemporaryScheduleInput) (bool, error) {
	_, err := parseUUID("ScheduleID", input.ScheduleID)
	if err != nil {
		return false, err
	}

	tmp := schedule.TemporarySchedule{
		Start:  input.Start,
		End:    input.End,
		Shifts: input.Shifts,
	}

	var clearSet bool
	if input.ClearStart != nil || input.ClearEnd != nil {
		if input.ClearStart == nil {
			return false, validation.NewFieldError("ClearStart", "must be set if ClearEnd is set")
		}
		if input.ClearEnd == nil {
			return false, validation.NewFieldError("ClearEnd", "must be set if ClearStart is set")
		}
		clearSet = true
	}
	_, authorityErr := scheduleRotationManagementAuthority(ctx, scheduleRotationManagementUpdate)
	if authorityErr != nil {
		if a.UserStore == nil {
			// Missing validation dependencies must not permit unscoped access.
			return false, authorityErr
		}
		if err := permission.LimitCheckAny(ctx, permission.User); err != nil {
			return false, err
		}
		// User existence is global exact-base validation, independent of the
		// Schedule parent. Keep it in Normalize's existing per-shift order.
		check, err := a.UserStore.UserExists(ctx)
		if err != nil {
			return false, err
		}
		if _, validationErr := tmp.Normalize(check); validationErr != nil {
			return false, validationErr
		}
		if clearSet && !input.ClearEnd.After(*input.ClearStart) {
			return false, validation.NewFieldError("ClearEnd", "must be after ClearStart")
		}
		return false, authorityErr
	}

	return a.executeScheduleJSON(ctx, input)
}

func (a *Mutation) ClearTemporarySchedules(ctx context.Context, input graphql2.ClearTemporarySchedulesInput) (bool, error) {
	_, err := parseUUID("ScheduleID", input.ScheduleID)
	if err != nil {
		return false, err
	}
	_, err = scheduleRotationManagementAuthority(ctx, scheduleRotationManagementUpdate)
	if err != nil {
		// Match the Store's safe range checks without accessing Schedule data.
		var futureErr, rangeErr error
		if time.Until(input.End) <= 5*time.Minute {
			futureErr = validation.NewFieldError("End", "must be at least 5 min the future")
		}
		if !input.End.After(input.Start) {
			rangeErr = validation.NewFieldError("End", "must be after Start")
		}
		if validationErr := validate.Many(futureErr, rangeErr); validationErr != nil {
			return false, validationErr
		}
		return false, err
	}

	return a.executeScheduleJSON(ctx, input)
}

func (a *Mutation) TestContactMethod(ctx context.Context, id string) (bool, error) {
	cmID, err := validate.ParseUUID("ContactMethodID", id)
	if err != nil {
		return false, err
	}
	cm, err := (*App)(a).FindOneCM(ctx, cmID)
	if err != nil {
		return false, err
	}
	if cm == nil {
		return false, validation.NewGenericError("contact method not found")
	}
	err = a.auditContactMethodOperation(ctx, cmID, productaudit.ContactMethodTest, func(ctx context.Context, tx *sql.Tx) error {
		return a.NotificationStore.SendContactMethodTestTx(ctx, tx, cmID.String())
	})
	if err != nil {
		return false, err
	}

	return true, nil
}

func (a *Mutation) AddAuthSubject(ctx context.Context, input user.AuthSubject) (bool, error) {
	if err := permission.CheckCredentialIssuer(ctx); err != nil {
		return false, err
	}
	if _, err := isDefaultHuman(ctx); err != nil {
		return false, err
	}
	err := withProductAuditTx(ctx, a.DB, productaudit.AuthSubjectAdd, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		identity, err := authorizeDefaultUserTargetSnapshot(ctx, tx, input.UserID)
		if err != nil {
			return err
		}
		target.existing(identity)
		id, err := a.UserStore.AddAuthSubjectReceiptTx(ctx, tx, &input)
		if err != nil {
			return err
		}
		if id == 0 {
			target.NoChange = true
			return nil
		}
		if identity.ID == uuid.Nil {
			identity, err = auditedUserTarget(ctx, tx, input.UserID)
			if err != nil {
				return err
			}
			target.existing(identity)
		}
		target.SequenceID = id
		return nil
	})
	return err == nil, err
}

func (a *Mutation) DeleteAuthSubject(ctx context.Context, input user.AuthSubject) (bool, error) {
	return a.deleteAuthSubjectAudited(ctx, input)
}

func (a *Mutation) EndAllAuthSessionsByCurrentUser(ctx context.Context) (bool, error) {
	return a.endOtherSessionsAudited(ctx)
}

func (a *Mutation) DeleteAll(ctx context.Context, input []assignment.RawTarget) (bool, error) {
	return a.deleteAllConfirmed(ctx, input, nil)
}

func (a *Mutation) deleteAllConfirmed(ctx context.Context, input []assignment.RawTarget, confirmation *graphql2.DeletionSafetyConfirmationInput) (ok bool, err error) {
	if permission.IsPersonalKey(ctx) {
		for _, target := range input {
			switch target.TargetType() {
			case assignment.TargetTypeService, assignment.TargetTypeEscalationPolicy, assignment.TargetTypeSchedule,
				assignment.TargetTypeRotation, assignment.TargetTypeIntegrationKey, assignment.TargetTypeUserOverride,
				assignment.TargetTypeContactMethod, assignment.TargetTypeNotificationRule:
			default:
				return false, permission.NewAccessDenied("delete target is outside approved Personal API Key delegation")
			}
		}
	}
	audit := newDeleteAllAudit(ctx, a.DB, input)
	if audit != nil {
		audit.confirmation = confirmation
	}
	if audit != nil && audit.hasSession {
		defer func() {
			if _, ok := deletionSafetyError(err); !ok {
				err = sessionAuditSafeError(err)
			}
		}()
		if hasInheritedContextTx(ctx) {
			return false, sessionAuditSafeError(errors.New("transaction ownership unavailable"))
		}
	}
	defer func() {
		// Admission failures have no business transaction or trusted target.
		if audit != nil && !audit.started && err != nil {
			err = audit.nextAttempt().finish(err)
		}
	}()
	// Preserve User Store admission before any existence lookup, including
	// missing selectors, so incapable callers cannot distinguish User identities.
	if audit != nil && audit.hasUser {
		if err := permission.LimitCheckAny(ctx, permission.System, permission.Admin); err != nil {
			return false, err
		}
	}
	isDefault, err := isDefaultHuman(ctx)
	if err != nil {
		return false, err
	}
	var hasRootTarget, hasIntegrationKey, hasService, hasEPManagement bool
	for _, tgt := range input {
		if isDefault {
			switch tgt.TargetType() {
			case assignment.TargetTypeService, assignment.TargetTypeEscalationPolicy, assignment.TargetTypeSchedule, assignment.TargetTypeRotation, assignment.TargetTypeIntegrationKey, assignment.TargetTypeContactMethod, assignment.TargetTypeNotificationRule, assignment.TargetTypeUser, assignment.TargetTypeUserSession:
			default:
				return false, permission.NewAccessDenied("delete operation is outside approved Default management")
			}
		}
		if tgt.TargetType() == assignment.TargetTypeService {
			hasService = true
		}
		if tgt.TargetType() == assignment.TargetTypeIntegrationKey {
			hasIntegrationKey = true
		}
		switch tgt.TargetType() {
		case assignment.TargetTypeEscalationPolicy, assignment.TargetTypeSchedule, assignment.TargetTypeRotation:
			hasEPManagement = true
		}

		switch tgt.TargetType() {
		case assignment.TargetTypeService,
			assignment.TargetTypeSchedule,
			assignment.TargetTypeRotation,
			assignment.TargetTypeEscalationPolicy,
			assignment.TargetTypeIntegrationKey,
			assignment.TargetTypeUserOverride:
			hasRootTarget = true
		}
	}
	if hasIntegrationKey {
		// Deny incapable callers before any unrelated target-group writes.
		// Actual targets are still authorized inside each retry's transaction.
		if _, err := integrationKeyManagementAuthority(ctx); err != nil {
			return false, err
		}
	}

	if hasEPManagement {
		// EP and indirect Schedule/Rotation deletion require management eligibility
		// before the shared transaction can write any target group. Scope and
		// complete-set matching still apply independently inside each Store.
		if _, err := epManagementAuthority(ctx, epManagementDelete); err != nil {
			return false, err
		}
	}

	var homeOrganizationID *uuid.UUID
	if hasService {
		// Role-ineligible Service deletion must precede every target-group write.
		// Complete-set validation remains in the existing scoped Store operation.
		var err error
		homeOrganizationID, err = serviceManagementAuthority(ctx, serviceManagementDelete)
		if err != nil {
			return false, err
		}
	} else if hasRootTarget {
		var err error
		if hasEPManagement || hasIntegrationKey {
			homeOrganizationID, err = rootManagementHome(ctx)
		} else {
			homeOrganizationID, err = rootStoreOrganizationID(ctx)
		}
		if err != nil {
			return false, err
		}
	}

	// Retry because deleting frequently can cause a deadlock
	// under heavy load.
	retryLogger := retry.Log(ctx)
	if audit != nil {
		retryLogger = retry.Log(audit.retryContext())
	}
	err = retry.DoTemporaryError(func(int) error {
		var attempt *deleteAllAttempt
		if audit != nil {
			attempt = audit.nextAttempt()
		}
		return a.tryDeleteAll(ctx, input, homeOrganizationID, attempt)
	},
		retryLogger,
		retry.Limit(5),
		retry.FibBackoff(time.Second),
	)

	return err == nil, err
}

func (a *Mutation) tryDeleteAll(ctx context.Context, input []assignment.RawTarget, homeOrganizationID *uuid.UUID, audit *deleteAllAttempt) (err error) {
	if audit != nil {
		defer func() {
			if audit.plan.hasSession {
				if recover() != nil {
					err = errors.New("user_session.revoke transaction failed")
					audit.auditFailed = true
				}
			}
			err = audit.finish(err)
		}()
	}
	isDefault, err := isDefaultHuman(ctx)
	if err != nil {
		return err
	}
	var tx *sql.Tx
	if audit == nil {
		tx, err = a.DB.BeginTx(ctx, nil)
	} else {
		tx, err = audit.begin(ctx)
	}
	if err != nil {
		return err
	}
	if audit == nil {
		defer sqlutil.Rollback(ctx, "graphql: delete all", tx)
	}

	m := make(map[assignment.TargetType][]string)
	for _, tgt := range input {
		m[tgt.TargetType()] = append(m[tgt.TargetType()], tgt.TargetID())
	}
	if isDefault {
		for _, id := range m[assignment.TargetTypeUserSession] {
			var owner string
			err := tx.QueryRowContext(ctx, `SELECT user_id FROM auth_user_sessions WHERE id=$1 FOR UPDATE`, id).Scan(&owner)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return err
			}
			if err := authorizeDefaultUserTarget(ctx, tx, owner); err != nil {
				return err
			}
		}
	}

	// Native enforcement already stabilized both profiles before this point.
	// Resolve scopes from their certified existing subsets in the original group order.
	rootScopes := make(map[assignment.TargetType]*uuid.UUID)

	order := []assignment.TargetType{
		assignment.TargetTypeRotation,
		assignment.TargetTypeUserOverride,
		assignment.TargetTypeSchedule,
		assignment.TargetTypeCalendarSubscription,
		assignment.TargetTypeUser,
		assignment.TargetTypeIntegrationKey,
		assignment.TargetTypeHeartbeatMonitor,
		assignment.TargetTypeService,
		assignment.TargetTypeEscalationPolicy,
		assignment.TargetTypeNotificationRule,
		assignment.TargetTypeContactMethod,
		assignment.TargetTypeUserSession,
	}

	var confirmation *graphql2.DeletionSafetyConfirmationInput
	if audit != nil {
		confirmation = audit.plan.confirmation
	}
	ctx, err = enforceDeleteAll(ctx, tx, input, confirmation)
	if err != nil {
		return err
	}

	if isDefault && len(m[assignment.TargetTypeUser]) > 0 {
		existing, err := guard.UserTargets(ctx, tx, m[assignment.TargetTypeUser])
		if err != nil {
			return err
		}
		for _, id := range existing {
			if err := authorizeDefaultUserTarget(ctx, tx, id); err != nil {
				return err
			}
		}
	}

	if audit != nil {
		audit.groupsStarted = true
	}
	for _, typ := range order {
		ids := m[typ]
		if len(ids) == 0 {
			continue
		}
		switch typ {
		case assignment.TargetTypeUserOverride:
			if audit == nil {
				err = a.OverrideStore.DeleteUserOverrideTxScoped(ctx, tx, ids, homeOrganizationID)
			} else {
				result, deleteErr := a.OverrideStore.DeleteUserOverrideForAuditTx(ctx, tx, ids, homeOrganizationID)
				audit.collectUO(result)
				err = audit.uoCaptureError(deleteErr)
			}
			err = errors.Wrap(err, "delete user overrides")
		case assignment.TargetTypeUser:
			if audit == nil {
				err = errors.Wrap(a.UserStore.DeleteManyTx(ctx, tx, ids), "delete users")
			} else {
				result, deleteErr := a.UserStore.DeleteManyForAuditTx(ctx, tx, ids, audit.userBase, audit.plan.userIntents)
				audit.userTargets, audit.userReceipts = result.Targets, result.Receipts
				err = deleteErr
				err = errors.Wrap(audit.userCaptureError(err), "delete users")
			}
		case assignment.TargetTypeService:
			// Resolve only this group's scope. In particular, a Foreign Service
			// must not grant its Organization to Schedule/Rotation/EP deletion.
			var serviceOrg *uuid.UUID
			var existing []string
			existing, err = guard.ServiceTargets(ctx, tx, ids)
			if err == nil {
				serviceOrg, err = serviceDeleteTargetOrganization(ctx, tx, existing)
			}
			if err == nil && audit != nil {
				err = audit.capture(ctx, existing, serviceOrg)
			}
			if err == nil {
				if audit != nil {
					audit.service.deletedRoots, err = a.ServiceStore.DeleteManyForAuditTx(ctx, tx, ids, serviceOrg)
				} else {
					err = a.ServiceStore.DeleteManyTx(ctx, tx, ids, serviceOrg)
				}
			}
			if err == nil && audit != nil {
				err = audit.witness(ctx)
			}
			err = errors.Wrap(err, "delete services")
		case assignment.TargetTypeEscalationPolicy:
			var policyOrg *uuid.UUID
			var existing []string
			existing, err = guard.EPTargets(ctx, tx, ids)
			if err == nil {
				policyOrg, err = existingRootDeleteTargetOrganization(ctx, tx, typ, existing)
			}
			if err == nil && audit != nil {
				err = audit.captureEP(ctx, existing, policyOrg)
			}
			if err == nil {
				if audit == nil {
					err = a.PolicyStore.DeleteManyPoliciesTx(ctx, tx, ids, policyOrg)
				} else {
					var receipts []escalation.DeleteReceipt
					receipts, err = a.PolicyStore.DeleteManyPoliciesForAuditTx(ctx, tx, ids, policyOrg)
					if err != nil {
						pg := sqlutil.MapError(err)
						audit.epInUse = pg != nil && pg.Code == "23503" && pg.ConstraintName == "services_escalation_policy_id_fkey"
					} else {
						err = audit.witnessEP(ctx, receipts)
					}
				}
			}
			err = errors.Wrap(err, "delete escalation policies")
		case assignment.TargetTypeIntegrationKey:
			err = errors.Wrap(a.deleteIntegrationKeysWithAudit(ctx, tx, ids, audit), "delete integration keys")
		case assignment.TargetTypeSchedule:
			var existing []string
			existing, err = guard.ScheduleTargets(ctx, tx, ids)
			if err == nil {
				rootScopes[typ], err = existingRootDeleteTargetOrganization(ctx, tx, typ, existing)
			}
			// Stabilization already locked and checked the real closure with
			// NOWAIT. The raw missing selectors never enter scope or capture.
			if err == nil && audit != nil {
				err = audit.captureSR(ctx, sraudit.Schedule, existing, rootScopes[typ])
			}
			if err == nil {
				if audit == nil {
					err = a.ScheduleStore.DeleteManyTx(ctx, tx, ids, rootScopes[typ])
				} else {
					var receipts []sraudit.Receipt
					receipts, err = a.ScheduleStore.DeleteManyForAuditTx(ctx, tx, ids, rootScopes[typ])
					if err == nil {
						err = audit.witnessSR(ctx, sraudit.Schedule, receipts)
					}
				}
			}
			err = errors.Wrap(err, "delete schedules")
		case assignment.TargetTypeCalendarSubscription:
			err = errors.Wrap(a.CalSubStore.DeleteTx(ctx, tx, permission.UserID(ctx), ids...), "delete calendar subscriptions")
		case assignment.TargetTypeRotation:
			var existing []string
			existing, err = guard.RotationTargets(ctx, tx, ids)
			if err == nil && len(existing) > 0 {
				rootScopes[typ], err = existingRootDeleteTargetOrganization(ctx, tx, typ, existing)
			}
			if err == nil {
				err = validateScheduleRotationDeleteTx(ctx, tx, map[assignment.TargetType][]string{typ: existing}, rootScopes[typ], nil)
			}
			if err == nil && audit != nil {
				err = audit.captureSR(ctx, sraudit.Rotation, existing, rootScopes[typ])
			}
			if err == nil {
				if audit == nil {
					err = a.RotationStore.DeleteManyTx(ctx, tx, ids, rootScopes[typ])
				} else {
					var receipts []sraudit.Receipt
					receipts, err = a.RotationStore.DeleteManyForAuditTx(ctx, tx, ids, rootScopes[typ])
					if err == nil {
						err = audit.witnessSR(ctx, sraudit.Rotation, receipts)
					}
				}
			}
			err = errors.Wrap(err, "delete rotations")
		case assignment.TargetTypeContactMethod:
			if audit == nil {
				err = a.CMStore.Delete(ctx, tx, ids...)
			} else {
				result, deleteErr := a.CMStore.DeleteForAuditTx(ctx, tx, ids...)
				audit.collect(result, "contact_method")
				err = deleteErr
			}
			err = errors.Wrap(err, "delete contact methods")
		case assignment.TargetTypeNotificationRule:
			if audit == nil {
				err = a.NRStore.DeleteTx(ctx, tx, ids...)
			} else {
				result, deleteErr := a.NRStore.DeleteForAuditTx(ctx, tx, ids...)
				audit.collect(result, "notification_rule")
				err = deleteErr
			}
			err = errors.Wrap(err, "delete notification rules")
		case assignment.TargetTypeHeartbeatMonitor:
			err = errors.Wrap(a.HeartbeatStore.DeleteTx(ctx, tx, ids...), "delete heartbeat monitors")
		case assignment.TargetTypeUserSession:
			if audit != nil && audit.plan.hasSession {
				audit.sessionReceipt, err = a.AuthHandler.EndUserSessionsForAuditTx(ctx, tx, audit.sessionEvent, ids...)
				if err != nil {
					err = audit.userCaptureError(err)
				}
			} else {
				err = a.AuthHandler.EndUserSessionTx(ctx, tx, ids...)
			}
		default:
			return validation.NewFieldError("type", "unsupported type "+typ.String())
		}
		if err != nil {
			return err
		}
	}

	if audit != nil {
		return audit.commit(ctx)
	}
	err = tx.Commit()
	if err != nil {
		return err
	}

	return nil
}
