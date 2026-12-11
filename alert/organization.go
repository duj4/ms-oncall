package alert

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/validation"
)

func checkOrganizationID(organizationID *uuid.UUID) error {
	if organizationID != nil && *organizationID == uuid.Nil {
		return validation.NewFieldError("OrganizationID", "must be specified")
	}
	return nil
}

// CheckOrganization authorizes current Alert access through its owning Service.
// Nil preserves the existing non-human path without an additional query. This
// is a non-locking check; it does not attribute historical events to an Organization.
func (s *Store) CheckOrganization(ctx context.Context, db gadb.DBTX, id int, organizationID *uuid.UUID) error {
	if organizationID == nil {
		return nil
	}
	if err := permission.LimitCheckAny(ctx, permission.User); err != nil {
		return err
	}
	if err := checkOrganizationID(organizationID); err != nil {
		return err
	}
	_, err := gadb.New(db).Alert_CheckOrganization(ctx, gadb.Alert_CheckOrganizationParams{
		ID: int64(id), OrganizationID: *organizationID,
	})
	return err
}

func (s *Store) checkServiceOrganization(ctx context.Context, db gadb.DBTX, serviceID string, organizationID *uuid.UUID) error {
	if organizationID == nil {
		return nil
	}
	if err := checkOrganizationID(organizationID); err != nil {
		return err
	}
	_, err := gadb.New(db).Alert_CheckServiceOrganization(ctx, gadb.Alert_CheckServiceOrganizationParams{
		ID: uuid.MustParse(serviceID), OrganizationID: *organizationID,
	})
	if err == sql.ErrNoRows {
		return validation.NewFieldError("ServiceID", "service does not exist")
	}
	return err
}

func requireGlobalAlertAuthority(ctx context.Context) error {
	ec, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return err
	}
	if !ec.Privileges().PlatformAdmin() {
		return permission.NewAccessDenied("PlatformAdmin authority is required")
	}
	return nil
}

// scopedAlertIDs filters only explicitly supplied IDs. Global callers must
// first establish the typed PlatformAdmin authority.
func scopedAlertIDs(ctx context.Context, tx *sql.Tx, ids []int64, home *uuid.UUID, global bool) ([]int64, error) {
	if home == nil && !global {
		return ids, nil
	}
	if err := checkOrganizationID(home); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT a.id FROM alerts a
		JOIN services s ON s.id = a.service_id
		JOIN normal_organizations n ON n.organization_id = s.organization_id
		WHERE a.id = ANY($1::bigint[]) AND ($2::uuid IS NULL OR s.organization_id = $2)
		ORDER BY a.id`, ids, home)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}
