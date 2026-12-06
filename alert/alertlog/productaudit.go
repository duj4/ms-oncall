package alertlog

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/sqlc-dev/pqtype"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
)

type ProductOperation string

const (
	ProductCreate             ProductOperation = "alert.create"
	ProductAcknowledge        ProductOperation = "alert.acknowledge"
	ProductClose              ProductOperation = "alert.close"
	ProductEscalate           ProductOperation = "alert.escalate"
	ProductAcknowledgeService ProductOperation = "alert.acknowledge_service"
	ProductCloseService       ProductOperation = "alert.close_service"
	ProductCloseMatching      ProductOperation = "alert.close_matching"
	ProductIntegrationIngress ProductOperation = "alert.integration_ingress"
)

type alertAuditKey struct{}
type alertAudit struct {
	operation   ProductOperation
	correlation productaudit.Correlation
	attempt     *productaudit.Attempt
}

func WithProductOperation(ctx context.Context, op ProductOperation) context.Context {
	return context.WithValue(ctx, alertAuditKey{}, alertAudit{operation: op, correlation: productaudit.CorrelationFor(ctx)})
}

func ProductOperationFromContext(ctx context.Context) ProductOperation {
	info, _ := ctx.Value(alertAuditKey{}).(alertAudit)
	return info.operation
}

func WithProductAttempt(ctx context.Context, attempt *productaudit.Attempt) context.Context {
	info, _ := ctx.Value(alertAuditKey{}).(alertAudit)
	info.attempt = attempt
	return context.WithValue(ctx, alertAuditKey{}, info)
}

type alertAuditMetadata struct {
	Operation          ProductOperation `json:"operation"`
	ActorKind          string           `json:"actor_kind"`
	RepresentedHumanID string           `json:"represented_human_id,omitempty"`
	ActorID            string           `json:"actor_id,omitempty"`
	AuthoritySource    string           `json:"authority_source"`
	AuthorityRole      string           `json:"authority_role"`
	OrganizationRole   string           `json:"organization_role,omitempty"`
	HomeOrganizationID string           `json:"actor_home_organization_id,omitempty"`
	RequestID          uuid.UUID        `json:"request_id"`
	AttemptID          uuid.UUID        `json:"attempt_id"`
	Outcome            string           `json:"outcome"`
}

func makeProductAudit(ctx context.Context, tx *sql.Tx, e *Entry) (pqtype.NullRawMessage, error) {
	info, ok := ctx.Value(alertAuditKey{}).(alertAudit)
	if !ok || info.operation == "" {
		return pqtype.NullRawMessage{}, nil
	}
	if tx == nil {
		return pqtype.NullRawMessage{}, productaudit.ErrUnavailable
	}
	actor := productaudit.BusinessActor(ctx)
	data := alertAuditMetadata{Operation: info.operation, ActorKind: actor.Kind, AuthoritySource: actor.Source,
		AuthorityRole: actor.Role, RequestID: info.correlation.RequestID, AttemptID: info.correlation.AttemptID, Outcome: "committed"}
	if actor.RepresentedHumanID != uuid.Nil {
		data.RepresentedHumanID = actor.RepresentedHumanID.String()
	}
	if actor.Kind == "human" || actor.RepresentedHumanID != uuid.Nil {
		data.ActorID = actor.ID.String()
		data.HomeOrganizationID = actor.HomeOrganizationID.String()
		data.OrganizationRole = actor.OrganizationRole
	}
	if info.operation == ProductIntegrationIngress {
		if !permission.Service(ctx) || !e.subject.integrationKeyID.Valid {
			return pqtype.NullRawMessage{}, productaudit.ErrUnavailable
		}
		machine, err := IntegrationActor(ctx, tx, e.subject.integrationKeyID.UUID)
		if err != nil {
			return pqtype.NullRawMessage{}, err
		}

		data.ActorKind, data.AuthoritySource, data.AuthorityRole = "machine", "authenticated_service_integration", "service_integration"
		data.ActorID = machine.ID.String()
		if info.attempt != nil {
			info.attempt.Actor(machine)
		}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return pqtype.NullRawMessage{}, productaudit.ErrUnavailable
	}
	return pqtype.NullRawMessage{RawMessage: raw, Valid: true}, nil
}

// IntegrationActor verifies the authenticated Key's persisted non-secret
// identity against the Service authorization on the request.
func IntegrationActor(ctx context.Context, tx *sql.Tx, key uuid.UUID) (productaudit.Actor, error) {
	var safeID uuid.UUID
	err := tx.QueryRowContext(ctx, `SELECT audit_resource_id FROM integration_keys
		WHERE id=$1 AND service_id=$2 AND audit_resource_id<>id FOR KEY SHARE`,
		key, permission.ServiceID(ctx)).Scan(&safeID)
	if err != nil || safeID == uuid.Nil {
		return productaudit.Actor{}, productaudit.ErrUnavailable
	}
	return productaudit.Actor{Kind: "machine", Source: "authenticated_service_integration", Role: "service_integration",
		OrganizationRole: "unknown", ID: safeID}, nil
}
