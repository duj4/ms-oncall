package graphqlapp

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/oncalldirectory"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

const maxDirectorySchedules = 32

func loadDirectoryPlatform(ctx context.Context, tx *sql.Tx, lock string) (graphql2.OnCallDirectoryPlatformSettings, error) {
	var settings graphql2.OnCallDirectoryPlatformSettings
	err := tx.QueryRowContext(ctx, "SELECT enabled, allowed_work_domains, revision FROM on_call_directory_platform_settings WHERE singleton"+lock).
		Scan(&settings.Enabled, pq.Array(&settings.AllowedWorkDomains), &settings.Revision)
	if err != nil {
		return settings, directoryUnavailable
	}
	if !slices.IsSorted(settings.AllowedWorkDomains) {
		return settings, directoryUnavailable
	}
	if settings.AllowedWorkDomains == nil {
		settings.AllowedWorkDomains = []string{}
	}
	return settings, nil
}

func (q *Query) OnCallDirectoryAccess(ctx context.Context) (*graphql2.OnCallDirectoryAccess, error) {
	tx, err := directoryReadTx(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "directory access", tx)
	actor, err := directoryActor(ctx, tx, false)
	if err != nil {
		return nil, err
	}
	settings, err := loadDirectoryPlatform(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	normal := actor.Classification == organization.ClassificationNormal
	if !normal && actor.UserRole != permission.RoleAdmin {
		return nil, permission.NewAccessDenied("Directory access is unavailable")
	}
	if err := tx.Commit(); err != nil {
		return nil, directoryUnavailable
	}
	return &graphql2.OnCallDirectoryAccess{
		Enabled:        settings.Enabled,
		ManagePlatform: actor.UserRole == permission.RoleAdmin,
		ManageHome:     normal && actor.Role == organization.OrganizationRoleAdmin,
		ManageContacts: normal,
	}, nil
}

func (q *Query) OnCallDirectoryPlatformSettings(ctx context.Context) (*graphql2.OnCallDirectoryPlatformSettings, error) {
	tx, err := directoryReadTx(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "directory platform settings", tx)
	actor, err := directoryActor(ctx, tx, false)
	if err != nil {
		return nil, err
	}
	if actor.UserRole != permission.RoleAdmin {
		return nil, permission.NewAccessDenied("current PlatformAdmin authority is required")
	}
	result, err := loadDirectoryPlatform(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, directoryUnavailable
	}
	return &result, nil
}

func (m *Mutation) SetOnCallDirectoryPlatformSettings(ctx context.Context, enabled bool, workDomains []string) (*graphql2.OnCallDirectoryPlatformSettings, error) {
	domains, err := oncalldirectory.NormalizeWorkDomains(workDomains)
	if err != nil {
		return nil, validation.NewFieldError("allowedWorkDomains", "enter valid work domains")
	}
	var result graphql2.OnCallDirectoryPlatformSettings
	err = withProductAuditTx(ctx, m.DB, productaudit.DirectoryPlatform, func(ctx context.Context, tx *sql.Tx, audit *productAuditTarget) error {
		current, err := loadDirectoryPlatform(ctx, tx, " FOR UPDATE")
		if err != nil {
			return err
		}
		actor, err := directoryActor(ctx, tx, true)
		if err != nil {
			return err
		}
		if actor.UserRole != permission.RoleAdmin {
			return permission.NewAccessDenied("current PlatformAdmin authority is required")
		}
		result = current
		audit.Fields = auditFieldMask(enabled != current.Enabled, !slices.Equal(domains, current.AllowedWorkDomains))
		if audit.Fields == 0 {
			audit.NoChange = true
			return nil
		}
		err = tx.QueryRowContext(ctx, "UPDATE on_call_directory_platform_settings SET enabled=$1, allowed_work_domains=$2, revision=revision+1 WHERE singleton RETURNING revision", enabled, pq.Array(domains)).
			Scan(&result.Revision)
		if err != nil {
			return err
		}
		result.Enabled, result.AllowedWorkDomains = enabled, domains
		audit.ResourceVersion = result.Revision
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (q *Query) OnCallDirectoryOrganizationSettings(ctx context.Context) (*graphql2.OnCallDirectoryOrganizationSettings, error) {
	tx, err := directoryReadTx(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "directory organization settings", tx)
	actor, err := directoryActor(ctx, tx, false)
	if err != nil {
		return nil, err
	}
	if err := requireDirectoryHomeAdmin(actor); err != nil {
		return nil, err
	}
	settings, err := loadDirectoryPlatform(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	out := graphql2.OnCallDirectoryOrganizationSettings{
		PlatformEnabled: settings.Enabled,
		Schedules:       []graphql2.OnCallDirectoryScheduleSelection{},
	}
	err = tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT enabled FROM on_call_directory_organizations WHERE organization_id=$1), false)", actor.OrganizationID).Scan(&out.Enabled)
	if err != nil {
		return nil, directoryUnavailable
	}
	rows, err := tx.QueryContext(ctx, "SELECT s.id, s.name, p.schedule_id IS NOT NULL FROM schedules s LEFT JOIN on_call_directory_schedules p ON p.schedule_id=s.id AND p.organization_id=s.organization_id WHERE s.organization_id=$1 ORDER BY s.name, s.id LIMIT 1025", actor.OrganizationID)
	if err != nil {
		return nil, directoryUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var item graphql2.OnCallDirectoryScheduleSelection
		if err := rows.Scan(&item.ID, &item.Name, &item.Published); err != nil {
			return nil, directoryUnavailable
		}
		out.Schedules = append(out.Schedules, item)
	}
	if rows.Err() != nil || len(out.Schedules) > 1024 || tx.Commit() != nil {
		return nil, directoryUnavailable
	}
	return &out, nil
}

func (m *Mutation) SetOnCallDirectoryOrganizationEnabled(ctx context.Context, enabled bool) (bool, error) {
	err := withProductAuditTx(ctx, m.DB, productaudit.DirectoryOrganization, func(ctx context.Context, tx *sql.Tx, audit *productAuditTarget) error {
		settings, err := loadDirectoryPlatform(ctx, tx, " FOR SHARE")
		if err != nil {
			return err
		}
		actor, err := directoryActor(ctx, tx, true)
		if err != nil {
			return err
		}
		if err := requireDirectoryHomeAdmin(actor); err != nil {
			return err
		}
		org := actor.OrganizationID
		audit.existing(productaudit.Target{ID: org, OrganizationID: org})
		var changed uuid.UUID
		if enabled {
			if !settings.Enabled {
				return permission.NewAccessDenied("Directory publication is paused")
			}
			err = tx.QueryRowContext(ctx, "INSERT INTO on_call_directory_organizations (organization_id, enabled) VALUES ($1, true) ON CONFLICT (organization_id) DO UPDATE SET enabled=true WHERE NOT on_call_directory_organizations.enabled RETURNING organization_id", org).Scan(&changed)
		} else {
			err = tx.QueryRowContext(ctx, "UPDATE on_call_directory_organizations SET enabled=false WHERE organization_id=$1 AND enabled RETURNING organization_id", org).Scan(&changed)
		}
		if errors.Is(err, sql.ErrNoRows) {
			audit.NoChange = true
			return nil
		}
		if err != nil {
			return err
		}
		audit.Fields = auditFieldMask(enabled, !enabled)
		if enabled {
			return nil
		}

		rows, err := tx.QueryContext(ctx, "DELETE FROM on_call_directory_schedules WHERE organization_id=$1 RETURNING schedule_id", org)
		if err != nil {
			return err
		}
		withdrawn, err := directoryScheduleIDs(rows)
		if err != nil {
			return err
		}
		for _, id := range withdrawn {
			if err := productaudit.Committed(ctx, tx, productaudit.DirectoryScheduleWithdraw,
				productaudit.CorrelationFor(ctx), productaudit.Target{ID: id, OrganizationID: org}); err != nil {
				return err
			}
		}
		return nil
	})
	return err == nil, err
}

func directoryScheduleIDs(rows *sql.Rows) ([]uuid.UUID, error) {
	defer rows.Close()
	var result []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

func (m *Mutation) SetOnCallDirectorySchedules(ctx context.Context, scheduleIDs []string) (bool, error) {
	parsed, err := validate.ParseManyUUID("scheduleIDs", scheduleIDs, maxDirectorySchedules)
	if err != nil {
		return false, err
	}
	desired := make(map[uuid.UUID]bool, len(parsed))
	for _, id := range parsed {
		desired[id] = true
	}
	err = withProductAuditTx(ctx, m.DB, productaudit.DirectorySchedulePublish, func(ctx context.Context, tx *sql.Tx, audit *productAuditTarget) error {
		settings, err := loadDirectoryPlatform(ctx, tx, " FOR SHARE")
		if err != nil {
			return err
		}
		actor, err := directoryActor(ctx, tx, true)
		if err != nil {
			return err
		}
		if err := requireDirectoryHomeAdmin(actor); err != nil {
			return err
		}
		org := actor.OrganizationID
		audit.NoChange = true // Each actual addition or removal has its own receipt.
		var enabled bool
		err = tx.QueryRowContext(ctx, "SELECT enabled FROM on_call_directory_organizations WHERE organization_id=$1 FOR UPDATE", org).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) && len(desired) == 0 {
			return nil
		}
		if err != nil {
			return directoryUnavailable
		}
		rows, err := tx.QueryContext(ctx, "SELECT schedule_id FROM on_call_directory_schedules WHERE organization_id=$1 ORDER BY schedule_id", org)
		if err != nil {
			return err
		}
		have, err := directoryScheduleIDs(rows)
		if err != nil {
			return err
		}
		if len(have) > maxDirectorySchedules {
			return directoryUnavailable
		}
		for _, id := range have {
			if desired[id] {
				delete(desired, id)
				continue
			}
			var removed uuid.UUID
			err = tx.QueryRowContext(ctx, "DELETE FROM on_call_directory_schedules WHERE organization_id=$1 AND schedule_id=$2 RETURNING schedule_id", org, id).Scan(&removed)
			if errors.Is(err, sql.ErrNoRows) {
				continue // An independent Schedule deletion already removed it.
			}
			if err != nil {
				return err
			}
			if err := productaudit.Committed(ctx, tx, productaudit.DirectoryScheduleWithdraw,
				productaudit.CorrelationFor(ctx), productaudit.Target{ID: id, OrganizationID: org}); err != nil {
				return err
			}
		}
		if len(desired) != 0 && (!settings.Enabled || !enabled) {
			return permission.NewAccessDenied("Directory publication is paused")
		}
		for _, id := range parsed {
			if !desired[id] {
				continue
			}
			delete(desired, id)
			var added uuid.UUID
			err = tx.QueryRowContext(ctx, "INSERT INTO on_call_directory_schedules (organization_id,schedule_id) SELECT organization_id,id FROM schedules WHERE id=$1 AND organization_id=$2 RETURNING schedule_id", id, org).Scan(&added)
			if errors.Is(err, sql.ErrNoRows) {
				return validation.NewFieldError("scheduleIDs", "schedule is unavailable for publication")
			}
			if err != nil {
				return err
			}
			if err := productaudit.Committed(ctx, tx, productaudit.DirectorySchedulePublish,
				productaudit.CorrelationFor(ctx), productaudit.Target{ID: id, OrganizationID: org}); err != nil {
				return err
			}
		}
		return nil
	})
	return err == nil, err
}
