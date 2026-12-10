package integrationkey

import (
	"context"
	"database/sql"

	collector "github.com/target/goalert/internal/deletionguard"

	"github.com/target/goalert/auth/authtoken"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"

	"github.com/google/uuid"
	"github.com/pkg/errors"
)

type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

func (s *Store) Authorize(ctx context.Context, tok authtoken.Token, t Type) (context.Context, error) {
	var serviceID string
	var err error
	permission.SudoContext(ctx, func(c context.Context) {
		serviceID, err = s.GetServiceID(c, tok.ID.String(), t)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ctx, permission.Unauthorized()
	}
	if err != nil {
		return ctx, errors.Wrap(err, "lookup serviceID")
	}
	ctx = permission.ServiceSourceContext(ctx, serviceID, &permission.SourceInfo{
		Type: permission.SourceTypeIntegrationKey,
		ID:   tok.ID.String(),
	})
	return ctx, nil
}

func (s *Store) GetServiceID(ctx context.Context, id string, t Type) (string, error) {
	keyUUID, err := validate.ParseUUID("IntegrationKeyID", id)
	err = validate.Many(
		err,
		validate.OneOf("IntegrationType", t, TypeGrafana, TypeSite24x7, TypePrometheusAlertmanager, TypeGeneric, TypeEmail),
	)
	if err != nil {
		return "", err
	}
	err = permission.LimitCheckAny(ctx, permission.System, permission.Admin, permission.User)
	if err != nil {
		return "", err
	}

	serviceID, err := gadb.New(s.db).IntKeyGetServiceID(ctx, gadb.IntKeyGetServiceIDParams{
		ID:   keyUUID,
		Type: gadb.EnumIntegrationKeysType(t),
	})

	if errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if err != nil {
		return "", errors.WithMessage(err, "lookup failure")
	}

	return serviceID.String(), nil
}

func (s *Store) Create(ctx context.Context, dbtx gadb.DBTX, i *IntegrationKey, organizationID *uuid.UUID) (*IntegrationKey, error) {
	if permission.IsPersonalKey(ctx) {
		tx, _ := dbtx.(*sql.Tx)
		if err := checkPersonalIssuer(ctx, tx, i.ServiceID, organizationID); err != nil {
			return nil, err
		}
	}
	err := permission.LimitCheckAny(ctx, permission.Admin, permission.User)
	if err != nil {
		return nil, err
	}

	n, err := i.Normalize()
	if err != nil {
		return nil, err
	}

	serviceUUID, err := uuid.Parse(n.ServiceID)
	if err != nil {
		return nil, err
	}

	// Preserve local validation precedence; ownership is checked only when the
	// owning Service is needed for persistence, in the caller's transaction.
	if organizationID != nil {
		if *organizationID == uuid.Nil {
			return nil, validation.NewFieldError("OrganizationID", "must be specified")
		}
		_, err = gadb.New(dbtx).IntKeyCheckServiceOrganization(ctx, gadb.IntKeyCheckServiceOrganizationParams{
			ServiceID: serviceUUID, OrganizationID: *organizationID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil, validation.NewFieldError("ServiceID", "does not exist")
		}
		if err != nil {
			return nil, err
		}
	}

	keyUUID := uuid.New()
	n.ID = keyUUID.String()
	auditID, err := gadb.New(dbtx).IntKeyCreate(ctx, gadb.IntKeyCreateParams{
		ID:           keyUUID,
		Name:         n.Name,
		Type:         gadb.EnumIntegrationKeysType(n.Type),
		ServiceID:    serviceUUID,
		LifetimeDays: int32(*n.LifetimeDays),

		ExternalSystemName: sql.NullString{String: n.ExternalSystemName, Valid: n.ExternalSystemName != ""},
	})
	if err != nil {
		return nil, err
	}

	n.AuditResourceID = auditID.String()
	return n, nil
}

func checkPersonalIssuer(ctx context.Context, tx *sql.Tx, serviceID string, org *uuid.UUID) error {
	if err := CheckPersonalKeyManagementTx(ctx, tx, org); err != nil {
		return err
	}
	id, err := uuid.Parse(serviceID)
	if err != nil || id == uuid.Nil {
		return permission.NewAccessDenied("Integration Key management authority is required")
	}
	var target uuid.UUID
	err = tx.QueryRowContext(ctx, `
		SELECT s.id FROM services s
		JOIN organizations o ON o.id=s.organization_id AND o.classification='NORMAL'
		JOIN normal_organizations n ON n.organization_id=o.id AND n.organization_classification=o.classification
		WHERE s.id=$1 AND s.organization_id=$2 FOR SHARE OF s,o,n`, id, *org).Scan(&target)
	if errors.Is(err, sql.ErrNoRows) {
		return permission.NewAccessDenied("Integration Key management authority is required")
	}
	return err
}

// CheckPersonalKeyManagementTx locks the exact Personal Key and represented
// User authority until a Service Integration Key write finishes.
func CheckPersonalKeyManagementTx(ctx context.Context, tx *sql.Tx, org *uuid.UUID) error {
	deny := permission.NewAccessDenied("Integration Key management authority is required")
	owner, ok := permission.PersonalKeyOwner(ctx)
	if !ok || tx == nil || org == nil || *org == uuid.Nil || org.String() == organization.DefaultOrganizationID {
		return deny
	}
	var id uuid.UUID
	err := tx.QueryRowContext(ctx, `
		SELECT k.id FROM personal_graphql_api_keys k
		JOIN users u ON u.id=k.user_id AND u.personal_key_authority_version=k.authority_version
		WHERE k.id=$1 AND k.user_id=$2 AND k.revoked_at IS NULL
			AND k.created_at <= personal_key_clock() AND k.expires_at > personal_key_clock()
			AND ((k.platform_admin AND u.role='admin' AND $4)
				OR (NOT k.platform_admin AND u.role='user' AND NOT $4
					AND k.home_organization_id=$3 AND k.organization_role='ORG_ADMIN'))
		FOR SHARE OF k,u`, permission.Source(ctx).ID, owner, *org, permission.BusinessAdmin(ctx)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return deny
	}
	return err
}

func (s *Store) Delete(ctx context.Context, dbtx gadb.DBTX, id string, organizationID *uuid.UUID) error {
	return s.DeleteMany(ctx, dbtx, []string{id}, organizationID)
}

func (s *Store) DeleteMany(ctx context.Context, dbtx gadb.DBTX, ids []string, organizationID *uuid.UUID) error {
	err := permission.LimitCheckAny(ctx, permission.Admin, permission.User)
	if err != nil {
		return err
	}

	_, err = validate.ParseManyUUID("IntegrationKeyID", ids, 50)
	if err != nil {
		return err
	}

	tx, _ := dbtx.(*sql.Tx)
	existing, err := collector.ConsumeIntegrationKey(ctx, tx, ids)
	if err != nil {
		return err
	}
	uuids, err := validate.ParseManyUUID("IntegrationKeyID", existing, 50)
	if err != nil {
		return err
	}
	if organizationID == nil {
		return gadb.New(dbtx).IntKeyDelete(ctx, uuids)
	}
	if *organizationID == uuid.Nil {
		return validation.NewFieldError("OrganizationID", "must be specified")
	}
	want := make(map[uuid.UUID]struct{}, len(uuids))
	for _, id := range uuids {
		want[id] = struct{}{}
	}
	// The count predicate prevents partial deletion even without a caller Tx.
	// DeleteAll also rolls back earlier target groups on a mismatch.
	rows, err := gadb.New(dbtx).IntKeyDeleteOrganization(ctx, gadb.IntKeyDeleteOrganizationParams{
		Ids: uuids, OrganizationID: *organizationID,
	})
	if err != nil {
		return err
	}
	if rows != int64(len(want)) {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) FindOne(ctx context.Context, id string, organizationID *uuid.UUID) (*IntegrationKey, error) {
	keyUUID, err := validate.ParseUUID("IntegrationKeyID", id)
	if err != nil {
		return nil, err
	}

	err = permission.LimitCheckAny(ctx, permission.Admin, permission.User)
	if err != nil {
		return nil, err
	}

	scope, err := organizationScope(organizationID)
	if err != nil {
		return nil, err
	}
	row, err := gadb.New(s.db).IntKeyFindOne(ctx, gadb.IntKeyFindOneParams{ID: keyUUID, OrganizationID: scope})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &IntegrationKey{
		ID:        row.ID.String(),
		Name:      row.Name,
		Type:      Type(row.Type),
		ServiceID: row.ServiceID.String(),

		ExternalSystemName: row.ExternalSystemName.String,
		AuditResourceID:    row.AuditResourceID.String(),
	}, nil
}

func (s *Store) FindAllByService(ctx context.Context, serviceID string, organizationID *uuid.UUID) ([]IntegrationKey, error) {
	serviceUUID, err := validate.ParseUUID("ServiceID", serviceID)
	if err != nil {
		return nil, err
	}

	err = permission.LimitCheckAny(ctx, permission.Admin, permission.User)
	if err != nil {
		return nil, err
	}

	scope, err := organizationScope(organizationID)
	if err != nil {
		return nil, err
	}
	rows, err := gadb.New(s.db).IntKeyFindByService(ctx, gadb.IntKeyFindByServiceParams{ServiceID: serviceUUID, OrganizationID: scope})
	if err != nil {
		return nil, err
	}
	keys := make([]IntegrationKey, len(rows))
	for i, row := range rows {
		keys[i] = IntegrationKey{
			ID:        row.ID.String(),
			Name:      row.Name,
			Type:      Type(row.Type),
			ServiceID: row.ServiceID.String(),

			ExternalSystemName: row.ExternalSystemName.String,
			AuditResourceID:    row.AuditResourceID.String(),
		}
	}
	return keys, nil
}

// CheckOrganization authorizes a key through its immutable owning Service before
// an application boundary reads or mutates sensitive token/configuration state.
// Nil preserves the bounded non-human compatibility path without additional SQL.
func (s *Store) CheckOrganization(ctx context.Context, dbtx gadb.DBTX, id uuid.UUID, organizationID *uuid.UUID) error {
	if organizationID == nil {
		return nil
	}
	if err := permission.LimitCheckAny(ctx, permission.User); err != nil {
		return err
	}
	if *organizationID == uuid.Nil {
		return validation.NewFieldError("OrganizationID", "must be specified")
	}
	_, err := gadb.New(dbtx).IntKeyCheckOrganization(ctx, gadb.IntKeyCheckOrganizationParams{
		ID: id, OrganizationID: *organizationID,
	})
	return err
}

func organizationScope(id *uuid.UUID) (uuid.NullUUID, error) {
	if id == nil {
		return uuid.NullUUID{}, nil
	}
	if *id == uuid.Nil {
		return uuid.NullUUID{}, validation.NewFieldError("OrganizationID", "must be specified")
	}
	return uuid.NullUUID{UUID: *id, Valid: true}, nil
}
