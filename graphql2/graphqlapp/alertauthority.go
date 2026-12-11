package graphqlapp

import (
	"context"

	"github.com/google/uuid"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
)

func alertBatchScope(ctx context.Context) (home *uuid.UUID, global bool, err error) {
	if auth.RequesterFromContext(ctx) == nil && !permission.IsPersonalKey(ctx) {
		home, err = rootStoreOrganizationID(ctx)
		return home, false, err
	}
	ec, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return nil, false, err
	}
	if ec.Privileges().PlatformAdmin() {
		return nil, true, nil
	}
	home, err = rootStoreOrganizationID(ctx)
	return home, false, err
}

func (a *App) alertTargetScope(ctx context.Context, id int) (*uuid.UUID, error) {
	home, global, err := alertBatchScope(ctx)
	if err != nil || !global {
		return home, err
	}
	var target uuid.UUID
	err = a.DB.QueryRowContext(ctx, `
		SELECT s.organization_id FROM alerts a
		JOIN services s ON s.id = a.service_id
		JOIN normal_organizations n ON n.organization_id = s.organization_id
		WHERE a.id = $1`, id).Scan(&target)
	return &target, err
}

func requireServiceAlertAdministrator(ctx context.Context) error {
	if permission.System(ctx) {
		return nil
	}
	ec, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return err
	}
	if ec.Privileges().PlatformAdmin() || ec.Privileges().OrganizationRole() == organization.OrganizationRoleAdmin {
		return nil
	}
	return permission.NewAccessDenied("Organization administrator authority is required")
}
