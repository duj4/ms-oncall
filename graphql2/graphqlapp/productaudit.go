package graphqlapp

import (
	"context"
	"database/sql"
	"errors"

	"github.com/99designs/gqlgen/graphql"
	"github.com/google/uuid"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/util/errutil"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/validation"
)

// productAuditTarget is local to one synchronous resolver. The failure
// witness only receives identity explicitly observed before a business change.
type productAuditTarget struct {
	productaudit.Target
	failure productaudit.Target
}

func (t *productAuditTarget) existing(identity productaudit.Target) {
	t.Target, t.failure = identity, identity
}

func (t *productAuditTarget) existingOwner() {
	t.failure.OwnerID = t.OwnerID
	t.failure.OrganizationID = t.OrganizationID
}

// withProductAuditTx is for one approved mutation. A nested call stages its
// fact on the outer business transaction and never starts another writer.
func withProductAuditTx(ctx context.Context, db *sql.DB, op productaudit.Operation, fn func(context.Context, *sql.Tx, *productAuditTarget) error) (err error) {
	e := productaudit.Event{Operation: op, Actor: productaudit.BusinessActor(ctx), Correlation: productaudit.CorrelationFor(ctx)}
	ctx = productaudit.WithCorrelation(ctx, e.Correlation)
	var target productAuditTarget
	run := func(ctx context.Context, tx *sql.Tx) error {
		if err := fn(ctx, tx, &target); err != nil {
			return err
		}
		if target.NoChange {
			return nil
		}
		e.Target = target.Target
		e.Outcome, e.Reason = "committed", "applied"
		return productaudit.Append(ctx, tx, e)
	}
	if tx, ok := ctx.Value(txKey).(*sql.Tx); ok {
		return productAuditSafeError(run(ctx, tx))
	}

	attempt := productaudit.NewAttempt(ctx, db, e)
	defer func() {
		attempt.ObserveTarget(target.failure)
		err = productAuditSafeError(attempt.Finish(err))
	}()
	tx, err := attempt.Begin()
	if err != nil {
		return err
	}
	if err = run(context.WithValue(ctx, txKey, tx), tx); err != nil {
		return err
	}
	return attempt.Commit()
}

func productAuditSafeError(err error) error {
	if errors.Is(err, productaudit.ErrUnavailable) {
		return productaudit.ErrUnavailable
	}
	err = errutil.MapDBError(err)
	if err == nil || err == errAlreadySet || permission.IsPermissionError(err) || validation.IsClientError(err) ||
		errutil.IsLimitError(err) || errors.Is(err, productaudit.ErrCommitUnknown) || errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return errors.New("product mutation transaction failed")
}

// The User may have no committed Assignment, for example immediately after
// legacy local Create. Preserve that as an unknown target Org.
func auditedUserTarget(ctx context.Context, tx *sql.Tx, userID string) (productaudit.Target, error) {
	id, err := uuid.Parse(userID)
	if err != nil {
		return productaudit.Target{}, productaudit.ErrUnavailable
	}
	t := productaudit.Target{ID: id, OwnerID: id}
	var org uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT o.id
		FROM user_organization_assignments a
		JOIN organizations o ON o.id=a.effective_organization_id
			AND o.classification=a.effective_organization_classification
		WHERE a.user_id=$1 FOR SHARE OF a,o`, id).Scan(&org)
	if err == nil {
		t.OrganizationID = org
	} else if !errors.Is(err, sql.ErrNoRows) {
		return productaudit.Target{}, productaudit.ErrUnavailable
	}
	return t, nil
}

func auditedCMTarget(ctx context.Context, tx *sql.Tx, id uuid.UUID, owner string, org *uuid.UUID) (productaudit.Target, error) {
	user, err := auditedUserTarget(ctx, tx, owner)
	if err != nil {
		return productaudit.Target{}, err
	}
	if org != nil && *org != user.OrganizationID {
		return productaudit.Target{}, productaudit.ErrUnavailable
	}
	return productaudit.Target{ID: id, OwnerID: user.ID, OrganizationID: user.OrganizationID}, nil
}

func (m *Mutation) addAuditedStepAction(ctx context.Context, tx *sql.Tx, stepID, orgID uuid.UUID, dest gadb.DestV1) error {
	id, err := m.PolicyStore.AddStepActionReceiptTx(ctx, tx, stepID, dest)
	if err != nil {
		return err
	}
	target := productaudit.Target{ID: id, OrganizationID: orgID}
	var scheduleID, rotationID uuid.NullUUID
	err = tx.QueryRowContext(ctx, `SELECT escalation_policy_step_id, schedule_id, rotation_id
		FROM escalation_policy_actions WHERE id=$1`, id).Scan(&target.ParentID, &scheduleID, &rotationID)
	if err != nil {
		return productaudit.ErrUnavailable
	}
	switch {
	case scheduleID.Valid:
		target.RelatedType, target.RelatedID = "schedule", scheduleID.UUID
	case rotationID.Valid:
		target.RelatedType, target.RelatedID = "rotation", rotationID.UUID
	}
	return productaudit.Committed(ctx, tx, productaudit.ActionCreate, productaudit.CorrelationFor(ctx), target)
}

func auditFieldMask(present ...bool) int {
	var mask int
	for i, field := range present {
		if field {
			mask |= 1 << i
		}
	}
	return mask
}

func (a *Mutation) auditContactMethodOperation(ctx context.Context, id uuid.UUID, op productaudit.Operation, run func(context.Context, *sql.Tx) error) error {
	return withProductAuditTx(ctx, a.DB, op, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		owner, err := a.NotificationStore.ContactMethodOwnerTx(ctx, tx, id.String())
		if err != nil {
			return err
		}
		if op == productaudit.ContactMethodTest {
			if err := permission.LimitCheckAny(ctx, permission.MatchUser(owner)); err != nil {
				return err
			}
		}
		identity, err := auditedCMTarget(ctx, tx, id, owner, nil)
		if err != nil {
			return err
		}
		target.existing(identity)
		return run(ctx, tx)
	})
}

func fillBasicAuthAuditTarget(ctx context.Context, tx *sql.Tx, userID string, target *productaudit.Target) error {
	var err error
	*target, err = auditedUserTarget(ctx, tx, userID)
	if err != nil {
		return err
	}
	return tx.QueryRowContext(ctx, `SELECT id FROM auth_basic_users WHERE user_id=$1 FOR UPDATE`, target.ID).Scan(&target.SequenceID)
}

func (m *Mutation) setCreateFavorite(ctx context.Context, tx *sql.Tx, favorite assignment.Target) error {
	owner := permission.UserID(ctx)
	id, err := m.FavoriteStore.SetReceipt(ctx, tx, owner, favorite)
	if err != nil || id == 0 {
		return err
	}
	target, err := favoriteAuditTarget(ctx, tx, favorite, owner, id)
	if err != nil {
		return err
	}
	return productaudit.Committed(ctx, tx, productaudit.FavoriteSet, productaudit.CorrelationFor(ctx), target)
}

func favoriteAuditTarget(ctx context.Context, tx *sql.Tx, ref assignment.Target, owner string, receipt int64) (productaudit.Target, error) {
	target := productaudit.Target{ID: uuid.MustParse(ref.TargetID()), OwnerID: uuid.MustParse(owner), SequenceID: receipt}
	err := fillFavoriteAuditTarget(ctx, tx, ref.TargetType(), &target)
	return target, err
}

func fillFavoriteAuditTarget(ctx context.Context, tx *sql.Tx, kind assignment.TargetType, target *productaudit.Target) error {
	var query string
	switch kind {
	case assignment.TargetTypeService:
		target.RelatedType = "service"
		query = `SELECT organization_id FROM services WHERE id=$1`
	case assignment.TargetTypeSchedule:
		target.RelatedType = "schedule"
		query = `SELECT organization_id FROM schedules WHERE id=$1`
	case assignment.TargetTypeRotation:
		target.RelatedType = "rotation"
		query = `SELECT organization_id FROM rotations WHERE id=$1`
	case assignment.TargetTypeEscalationPolicy:
		target.RelatedType = "escalation_policy"
		query = `SELECT organization_id FROM escalation_policies WHERE id=$1`
	case assignment.TargetTypeUser:
		target.RelatedType = "user"
		user, err := auditedUserTarget(ctx, tx, target.ID.String())
		target.OrganizationID = user.OrganizationID
		return err
	default:
		return productaudit.ErrUnavailable
	}
	err := tx.QueryRowContext(ctx, query, target.ID).Scan(&target.OrganizationID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

func productAuditDiagnosticField(name string) bool {
	switch name {
	case "createAlert", "updateAlerts", "updateAlertsByService", "escalateAlerts", "setAlertNoiseReason",
		"createService", "createEscalationPolicy", "createEscalationPolicyStep", "createSchedule", "createRotation",
		"createIntegrationKey", "createPersonalKey", "revokePersonalKey", "createUser", "updateUser", "createBasicAuth", "updateBasicAuth", "addAuthSubject",
		"createUserContactMethod", "updateUserContactMethod", "createUserNotificationRule", "sendContactMethodVerification",
		"verifyContactMethod", "testContactMethod", "createUserOverride", "updateUserOverride",
		"setFavorite", "setConfig", "setSystemLimits", "setIntegrationKeyExpiryRecipients",
		"setOnCallDirectoryPlatformSettings", "setOnCallDirectoryOrganizationEnabled", "setOnCallDirectorySchedules", "setMyContactDirectoryPublication":
		return true
	default:
		return false
	}
}

func productAuditDiagnosticsSelected(ctx context.Context) bool {
	if permission.IsPersonalKey(ctx) {
		return true
	}
	if f := graphql.GetFieldContext(ctx); f != nil && f.Object == "Mutation" && productAuditDiagnosticField(f.Field.Name) {
		return true
	}
	if graphql.HasOperationContext(ctx) {
		op := graphql.GetOperationContext(ctx)
		if op.Operation != nil {
			for _, f := range graphql.CollectFields(op, op.Operation.SelectionSet, []string{"Mutation"}) {
				if productAuditDiagnosticField(f.Name) {
					return true
				}
			}
		}
	}
	return false
}

func productAuditDiagnosticContext(ctx context.Context) context.Context {
	if !productAuditDiagnosticsSelected(ctx) {
		return ctx
	}
	clean := log.WithField(log.FromContext(ctx).BackgroundContext(), "DiagnosticPolicy", "graphql_closed_projection")
	if id, err := uuid.Parse(log.RequestID(ctx)); err == nil && id != uuid.Nil {
		clean = log.WithField(clean, "RequestID", id.String())
	}
	return clean
}

func productAuditDiagnosticError(ctx context.Context, err error) error {
	if err == nil || !productAuditDiagnosticsSelected(ctx) {
		return err
	}
	if errors.Is(err, productaudit.ErrUnavailable) {
		return productaudit.ErrUnavailable
	}
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	return errors.New("GraphQL operation failed")
}
