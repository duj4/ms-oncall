package graphqlapp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/target/goalert/auth"
	ds "github.com/target/goalert/deletionsafety"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/service/updateaudit"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/validation"
)

// Project only this resolver's diagnostic context. Field.Name is the schema
// operation; Field.Alias is client text and must not select this policy. The
// real resolver/authentication context is never replaced by this log context.
func serviceUpdateDiagnosticContext(ctx context.Context) context.Context {
	field := graphql.GetFieldContext(ctx)
	if field == nil || field.Object != "Mutation" || field.Field.Name != "updateService" {
		return ctx
	}
	clean := log.FromContext(ctx).BackgroundContext()
	clean = log.WithField(clean, "MutationName", "updateService")
	if id, err := uuid.Parse(log.RequestID(ctx)); err == nil && id != uuid.Nil {
		clean = log.WithField(clean, "RequestID", id.String())
	}
	return clean
}

func newServiceUpdateAuditEvent(ctx context.Context, input graphql2.UpdateServiceInput) updateaudit.Event {
	e := updateaudit.Event{EventID: uuid.New(), AttemptID: uuid.New(), RequestID: uuid.New(), ActorKind: "unknown", AuthoritySource: "unknown", AuthorityRole: "unknown", OrganizationRole: "unknown", OccurredAt: time.Now()}
	if input.Name != nil {
		e.RequestedFields |= updateaudit.Name
	}
	if input.Description != nil {
		e.RequestedFields |= updateaudit.Description
	}
	if input.MaintenanceExpiresAt != nil {
		e.RequestedFields |= updateaudit.MaintenanceExpiresAt
	}
	if input.EscalationPolicyID != nil {
		e.RequestedFields |= updateaudit.EscalationPolicyID
	}
	if ctx != nil {
		if id, err := uuid.Parse(log.RequestID(ctx)); err == nil && id != uuid.Nil {
			e.RequestID = id
		}
	}
	return e
}

func serviceUpdateAuditEvent(ctx context.Context, input graphql2.UpdateServiceInput) updateaudit.Event {
	e := newServiceUpdateAuditEvent(ctx, input)
	if ctx == nil {
		return e
	}
	home, err := rootManagementHome(ctx)
	if err != nil {
		return e
	}
	if home == nil {
		if permission.System(ctx) && permission.UserID(ctx) == "" && !permission.Service(ctx) && auth.RequesterFromContext(ctx) == nil && executioncontext.ExecutionContextFromContext(ctx) == nil && permission.Source(ctx) == nil {
			e.ActorKind, e.AuthoritySource, e.AuthorityRole = "internal_system", "trusted_internal_system", "internal_system"
		}
		return e
	}
	if permission.IsPersonalKey(ctx) {
		actor := productaudit.BusinessActor(ctx)
		e.ActorKind, e.ActorID, e.RepresentedHumanID = actor.Kind, actor.ID, actor.RepresentedHumanID
		e.HomeOrganizationID, e.AuthoritySource = actor.HomeOrganizationID, actor.Source
		e.OrganizationRole, e.AuthorityRole = actor.OrganizationRole, actor.Role
		return e
	}
	ec := executioncontext.ExecutionContextFromContext(ctx)
	if permission.System(ctx) || permission.Service(ctx) || !permission.User(ctx) || ec == nil || ec.Privileges() == nil || ec.Privileges().PlatformAdmin() != permission.Admin(ctx) {
		return e
	}
	e.ActorKind, e.ActorID, e.HomeOrganizationID = "human", auth.RequesterFromContext(ctx).UserID(), *home
	e.AuthoritySource = "current_local_user_organization_at_admission"
	e.OrganizationRole = string(ec.Privileges().OrganizationRole())
	switch {
	case ec.Privileges().PlatformAdmin():
		e.AuthorityRole = "platform_admin"
	case ec.Privileges().OrganizationRole() == organization.OrganizationRoleAdmin:
		e.AuthorityRole = "org_admin"
	default:
		e.AuthorityRole = "org_member"
	}
	return e
}

func recordServiceUpdateAdmissionDenial(ctx context.Context, db *sql.DB, args map[string]any, denial error) {
	requester := auth.RequesterFromContext(ctx)
	source := permission.Source(ctx)
	if !permission.IsPermissionError(denial) || requester == nil || source == nil ||
		source.Type != permission.SourceTypeAuthProvider || source.ID != requester.SessionID().String() ||
		permission.UserID(ctx) != requester.UserID().String() || !permission.User(ctx) ||
		permission.System(ctx) || permission.Service(ctx) {
		return
	}
	authority := executioncontext.ExecutionContextFromContext(ctx)
	if !executioncontext.HumanAuthorityMissing(ctx) && authority.AuthorityMode() != executioncontext.AuthorityModeDefaultRestricted {
		return
	}
	// gqlgen supplies typed arguments. Unrecognized input yields a zero mask.
	input, _ := args["input"].(graphql2.UpdateServiceInput)
	event := newServiceUpdateAuditEvent(ctx, input)
	event.Outcome, event.Reason = "denied", "authority_denied"
	if err := updateaudit.RecordFailure(db, event); err != nil {
		serviceUpdateAuditFault(ctx, event, "persistence_unavailable")
	}
}

// This classification is about evidence returned by Commit, not a guess based
// on connection errors or on a later empty read. Transport and cancellation
// failures can have committed effects and must never replay the mutation.
func serviceUpdateCommitOutcome(err error) (string, string) {
	return productaudit.CommitOutcome(err)
}

// Retain existing safe permission/field behavior and error mapping. Never let
// raw SQL diagnostics reach the outer resolver logger, tracing or HTTP output.
func serviceUpdateSafeError(err error) error {
	var safety *ds.DeletionSafetyError
	if errors.As(err, &safety) {
		return safety
	}
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		// Preserve only this operation's existing field mappings. The generic
		// mapper also handles other domains and can include their SQL hints.
		if pg.Code == "23505" && pg.ConstraintName == "services_name_key" {
			return validation.NewFieldError("Name", "already in use")
		}
		if pg.Code == "23503" && pg.ConstraintName == "services_escalation_policy_id_fkey" {
			return validation.NewFieldError("EscalationPolicyID", "does not exist")
		}
		return errors.New("service.update transaction failed")
	}
	if permission.IsPermissionError(err) || validation.IsValidationError(err) {
		return err
	}
	return errors.New("service.update transaction failed")
}

const serviceUpdateFinishTimeout = productaudit.FinishTimeout

func commitServiceUpdate(ctx context.Context, tx *sql.Tx) (err error, finalized bool) {
	return productaudit.Commit(ctx, tx)
}

func releaseServiceUpdate(conn *sql.Conn, tx *sql.Tx, finalized bool) (rollbackErr error, released bool) {
	return productaudit.Release(conn, tx, finalized)
}

func serviceUpdateAuditFault(ctx context.Context, event updateaudit.Event, fault string) {
	clean := context.Background()
	if ctx != nil {
		clean = log.FromContext(ctx).BackgroundContext()
	}
	clean = log.WithFields(clean, log.Fields{
		"AuditOperation": "service.update", "AuditFault": fault,
		"AuditEventID": event.EventID.String(), "AuditAttemptID": event.AttemptID.String(),
		"AuditRequestID": event.RequestID.String(),
	})
	log.Log(clean, updateaudit.ErrUnavailable)
}

// A confirmed Commit already persisted both business and audit rows. Report
// cleanup uncertainty separately without claiming an audit-persistence gap.
func serviceUpdateCommittedCleanupFault(ctx context.Context, event updateaudit.Event) {
	clean := context.Background()
	if ctx != nil {
		clean = log.FromContext(ctx).BackgroundContext()
	}
	clean = log.WithFields(clean, log.Fields{
		"AuditOperation": "service.update", "AuditFault": "resource_release_unconfirmed",
		"AuditOutcome": "committed",
		"AuditEventID": event.EventID.String(), "AuditAttemptID": event.AttemptID.String(),
		"AuditRequestID": event.RequestID.String(),
	})
	log.Log(clean, errors.New("service.update committed; resource release unconfirmed"))
}

func finishServiceUpdateAudit(ctx context.Context, db *sql.DB, conn *sql.Conn, tx *sql.Tx, commitAttempted, commitFinalized bool, event updateaudit.Event, operationErr error) error {
	rollbackErr, released := releaseServiceUpdate(conn, tx, commitFinalized)
	if operationErr == nil {
		// UpdateService returns nil only after observing Commit return nil.
		// Cleanup must not replace that confirmed, atomic success with failure.
		if !released {
			serviceUpdateCommittedCleanupFault(ctx, event)
		}
		return nil
	}
	if commitAttempted {
		event.Outcome, event.Reason = serviceUpdateCommitOutcome(operationErr)
	} else {
		if event.Outcome == "validation_failed" && !validation.IsValidationError(serviceUpdateSafeError(operationErr)) && !errors.Is(operationErr, sql.ErrNoRows) {
			event.Outcome, event.Reason = "tx_failed", "write_failed"
		}
		if tx != nil {
			// ErrTxDone alone does not prove rollback; in particular cancellation
			// can race database/sql's automatic finalization.
			if rollbackErr != nil {
				event.Outcome, event.Reason = "rollback_unconfirmed", "rollback_unconfirmed"
			}
		}
	}
	event.EventID = uuid.New() // failure/uncertainty is separate from staged success
	event.OccurredAt = time.Now()
	safe := serviceUpdateSafeError(operationErr)
	if !released {
		serviceUpdateAuditFault(ctx, event, "resource_release_unconfirmed")
		return fmt.Errorf("%w; service.update audit persistence unavailable", safe)
	}
	if err := updateaudit.RecordFailure(db, event); err != nil {
		serviceUpdateAuditFault(ctx, event, "persistence_unavailable")
		return fmt.Errorf("%w; service.update audit persistence unavailable", safe)
	}
	return safe
}
