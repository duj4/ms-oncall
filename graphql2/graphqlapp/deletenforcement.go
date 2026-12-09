package graphqlapp

import (
	"context"
	"database/sql"
	"errors"

	"github.com/target/goalert/assignment"
	ds "github.com/target/goalert/deletionsafety"
	collector "github.com/target/goalert/deletionsafety/postgres"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/validation/validate"
)

// The generated GraphQL signature adds one optional argument. The existing Go
// entry stays source-compatible and enters the SAME protected implementation.
type deletionMutationResolver struct{ *Mutation }

func (a deletionMutationResolver) DeleteAll(ctx context.Context, input []assignment.RawTarget, confirmation *graphql2.DeletionSafetyConfirmationInput) (bool, error) {
	return a.deleteAllConfirmed(ctx, input, confirmation)
}

var deleteTargetKinds = map[assignment.TargetType]ds.ResourceKind{
	assignment.TargetTypeService:          ds.ResourceService,
	assignment.TargetTypeEscalationPolicy: ds.ResourceEscalationPolicy,
	assignment.TargetTypeSchedule:         ds.ResourceSchedule,
	assignment.TargetTypeRotation:         ds.ResourceRotation,
	assignment.TargetTypeUser:             ds.ResourceUser,
	assignment.TargetTypeContactMethod:    ds.ResourceContactMethod,
	assignment.TargetTypeNotificationRule: ds.ResourceNotificationRule,
	assignment.TargetTypeIntegrationKey:   ds.ResourceIntegrationKey,
	assignment.TargetTypeUserOverride:     ds.ResourceUserOverride,
}

func enforceDeleteAll(ctx context.Context, tx *sql.Tx, input []assignment.RawTarget, confirmation *graphql2.DeletionSafetyConfirmationInput) (context.Context, error) {
	// Selected Session revocation predates Deletion Safety. Keep its SD9
	// authorization, DELETE RETURNING receipt and audit on the existing shared
	// transaction; Sessions are not a general Deletion Safety root profile.
	if len(input) > 0 && input[0].TargetType() == assignment.TargetTypeUserSession {
		for _, raw := range input {
			if raw.TargetType() != assignment.TargetTypeUserSession {
				return ctx, previewUnavailable()
			}
		}
		return ctx, nil
	}

	var selectors []collector.Selector
	var keyIDs []string
	for _, raw := range input {
		kind, ok := deleteTargetKinds[raw.TargetType()]
		if !ok {
			return ctx, previewUnavailable()
		}
		selectors = append(selectors, collector.Selector{Kind: kind, ID: raw.TargetID()})
		if kind == ds.ResourceIntegrationKey {
			keyIDs = append(keyIDs, raw.TargetID())
		}
	}
	if len(selectors) == 0 {
		return ctx, nil
	}
	authority, err := newPreviewAuthority(ctx)
	if err != nil {
		return ctx, err
	}
	if len(keyIDs) > 0 {
		if len(keyIDs) != len(selectors) {
			return ctx, previewUnavailable()
		}
		ids, err := validate.ParseManyUUID("IntegrationKeyID", keyIDs, 50)
		if err != nil {
			return ctx, err
		}
		keyAuthority, err := integrationKeyManagementAuthority(ctx)
		if err != nil {
			return ctx, previewUnavailable()
		}
		// Reject the whole selection before dependency discovery can report
		// anything about an unavailable Key. The collector checks again under
		// the existing locks and binds the authoritative plan to this transaction.
		for _, id := range ids {
			scope, _, err := keyAuthority.keyTarget(ctx, tx, id.String())
			if err != nil {
				return ctx, previewUnavailable()
			}
			if permission.IsPersonalKey(ctx) {
				if err := integrationkey.CheckPersonalKeyManagementTx(ctx, tx, scope); err != nil {
					return ctx, previewUnavailable()
				}
			}
		}
	}
	expected := ""
	acknowledged := false
	if confirmation != nil {
		expected = confirmation.ExpectedImpactVersion
		acknowledged = confirmation.AcknowledgeImpacts
	}
	return collector.Enforce(ctx, tx, selectors, expected, acknowledged, authority.authorizeTarget)
}

func deletionSafetyError(err error) (*ds.DeletionSafetyError, bool) {
	var typed *ds.DeletionSafetyError
	if errors.As(err, &typed) {
		return &ds.DeletionSafetyError{Code: typed.Code}, true
	}
	return nil, false
}
