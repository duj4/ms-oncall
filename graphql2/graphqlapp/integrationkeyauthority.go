package graphqlapp

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
)

// integrationKeyAuthority is local to this GraphQL capability. Human authority
// comes from canonical request admission (current PostgreSQL User/Home/role),
// never a caller-supplied Organization or the legacy Admin bit alone.
type integrationKeyAuthority struct {
	home          *uuid.UUID
	platformAdmin bool
	system        bool
}

func integrationKeyAccessDenied() error {
	return permission.NewAccessDenied("Integration Key management authority is required")
}

func integrationKeyManagementAuthority(ctx context.Context) (*integrationKeyAuthority, error) {
	home, err := rootManagementHome(ctx)
	if err != nil {
		return nil, integrationKeyAccessDenied()
	}
	ec := executioncontext.ExecutionContextFromContext(ctx)
	if home == nil {
		// Preserve explicit trusted System/Engine calls, not an implicit nil-scope
		// Global grant to a source-less User/Admin, Machine or integration caller.
		if permission.System(ctx) && permission.UserID(ctx) == "" &&
			auth.RequesterFromContext(ctx) == nil && ec == nil && permission.Source(ctx) == nil {
			return &integrationKeyAuthority{system: true}, nil
		}
		return nil, integrationKeyAccessDenied()
	}
	if permission.System(ctx) || ec == nil || ec.Privileges() == nil {
		return nil, integrationKeyAccessDenied()
	}
	p := ec.Privileges()
	if p.PlatformAdmin() != permission.BusinessAdmin(ctx) ||
		(p.OrganizationRole() != organization.OrganizationRoleAdmin && !p.PlatformAdmin()) {
		return nil, integrationKeyAccessDenied()
	}
	return &integrationKeyAuthority{home: home, platformAdmin: p.PlatformAdmin()}, nil
}

// targetOrganization returns a concrete Store constraint for every Human
// target. Platform Administrators can manage supported keys across Normal Organizations.
func (a *integrationKeyAuthority) targetOrganization(id uuid.UUID, kind integrationkey.Type) (*uuid.UUID, error) {
	if id == uuid.Nil || id.String() == organization.DefaultOrganizationID {
		return nil, integrationKeyAccessDenied()
	}
	switch kind {
	case integrationkey.TypeGeneric, integrationkey.TypeGrafana, integrationkey.TypeSite24x7,
		integrationkey.TypePrometheusAlertmanager, integrationkey.TypeEmail:
		if a.system {
			return nil, nil
		}
		if a.home != nil && (a.platformAdmin || id == *a.home) {
			return &id, nil
		}
	}
	return nil, integrationKeyAccessDenied()
}

const integrationKeyNormalServiceJoin = `
	JOIN organizations o ON o.id = s.organization_id AND o.classification = 'NORMAL'
	JOIN normal_organizations n ON n.organization_id = o.id
		AND n.organization_classification = o.classification
`

// keyTarget resolves only the management identity and loads the current Key,
// Service and Organization together. The credential UUID stays in the Store model.
func (a *integrationKeyAuthority) keyTarget(ctx context.Context, dbtx gadb.DBTX, managementID string) (*uuid.UUID, *integrationkey.IntegrationKey, error) {
	id, err := uuid.Parse(managementID)
	if err != nil || id == uuid.Nil {
		return nil, nil, integrationKeyAccessDenied()
	}
	var org, credential, serviceID uuid.UUID
	var external sql.NullString
	var key integrationkey.IntegrationKey
	query := `
		SELECT k.id, k.service_id, s.organization_id, k.type, k.name, k.external_system_name
		FROM integration_keys k
		JOIN services s ON s.id = k.service_id
	`
	err = dbtx.QueryRowContext(ctx, query+integrationKeyNormalServiceJoin+" WHERE k.audit_resource_id = $1", id).
		Scan(&credential, &serviceID, &org, &key.Type, &key.Name, &external)
	if err != nil || credential == uuid.Nil || credential == id || serviceID == uuid.Nil {
		return nil, nil, integrationKeyAccessDenied()
	}
	scope, err := a.targetOrganization(org, key.Type)
	if err != nil {
		return nil, nil, err
	}
	key.ID = credential.String()
	key.AuditResourceID = id.String()
	key.ServiceID = serviceID.String()
	key.ExternalSystemName = external.String
	return scope, &key, nil
}

// lockKeyTarget rechecks authority following a possible lock wait.
func (a *integrationKeyAuthority) lockKeyTarget(ctx context.Context, tx *sql.Tx, managementID string) (*uuid.UUID, *integrationkey.IntegrationKey, error) {
	_, initial, err := a.keyTarget(ctx, tx, managementID)
	if err != nil {
		return nil, nil, err
	}
	var locked uuid.UUID
	err = tx.QueryRowContext(ctx, "SELECT id FROM integration_keys WHERE audit_resource_id = $1 FOR UPDATE", managementID).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, integrationKeyAccessDenied()
	}
	if err != nil {
		return nil, nil, err
	}
	scope, current, err := a.keyTarget(ctx, tx, managementID)
	if err != nil {
		return nil, nil, err
	}
	if current.ID != initial.ID || current.ID != locked.String() {
		return nil, nil, integrationKeyAccessDenied()
	}
	return scope, current, nil
}

// serviceTarget uses the caller's transaction so a newly created parent is
// visible before Key generation, while the existing FK/transaction semantics
// remain authoritative for persistence.
func (a *integrationKeyAuthority) serviceTarget(ctx context.Context, dbtx gadb.DBTX, id string, kind integrationkey.Type) (*uuid.UUID, error) {
	if a.system {
		return nil, nil
	}
	serviceID, err := uuid.Parse(id)
	if err != nil || serviceID == uuid.Nil {
		return nil, integrationKeyAccessDenied()
	}
	var org uuid.UUID
	err = dbtx.QueryRowContext(ctx, `
		SELECT s.organization_id FROM services s
	`+integrationKeyNormalServiceJoin+`
		WHERE s.id = $1 AND s.organization_id <> $2
	`, serviceID, organization.DefaultOrganizationID).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, integrationKeyAccessDenied()
	}
	if err != nil {
		return nil, err
	}
	return a.targetOrganization(org, kind)
}
