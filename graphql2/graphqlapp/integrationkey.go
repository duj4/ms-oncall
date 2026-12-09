package graphqlapp

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/config"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/search"
	"github.com/target/goalert/validation/validate"
)

type IntegrationKey App

func (a *App) IntegrationKey() graphql2.IntegrationKeyResolver { return (*IntegrationKey)(a) }

func (q *Query) IntegrationKey(ctx context.Context, id string) (*integrationkey.IntegrationKey, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return nil, err
	}
	organizationID, _, err := authority.keyTarget(ctx, q.DB, id)
	if err != nil {
		return nil, err
	}
	return q.IntKeyStore.FindOne(ctx, id, organizationID)
}

func (m *Mutation) CreateIntegrationKey(ctx context.Context, input graphql2.CreateIntegrationKeyInput) (key *integrationkey.IntegrationKey, err error) {
	if err := permission.CheckCredentialIssuer(ctx); err != nil {
		return nil, err
	}
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return nil, err
	}
	var serviceID string
	if input.ServiceID != nil {
		serviceID = *input.ServiceID
	}
	err = withProductAuditTx(ctx, m.DB, productaudit.IntegrationKeyCreate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		key = &integrationkey.IntegrationKey{
			ServiceID:    serviceID,
			Name:         input.Name,
			Type:         integrationkey.Type(input.Type),
			LifetimeDays: input.LifetimeDays,
		}
		if input.ExternalSystemName != nil {
			key.ExternalSystemName = *input.ExternalSystemName
		}
		// Keep local input validation ahead of target lookup. Human capability
		// was already checked before opening this transaction.
		if _, err := key.Normalize(); err != nil {
			return err
		}
		organizationID, err := authority.serviceTarget(ctx, tx, serviceID, key.Type)
		if err != nil {
			return err
		}
		if organizationID != nil {
			target.failure.OrganizationID = *organizationID
			if _, nested := inheritedCreationTarget(ctx); !nested {
				target.failure.ParentID = uuid.MustParse(serviceID)
			}
		}
		key, err = m.IntKeyStore.Create(ctx, tx, key, organizationID)
		if err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT k.audit_resource_id, s.id, s.organization_id
			FROM integration_keys k JOIN services s ON s.id=k.service_id
			WHERE k.id=$1 AND k.audit_resource_id<>k.id`, key.ID).Scan(&target.ID, &target.ParentID, &target.OrganizationID)
		if err != nil {
			return productaudit.ErrUnavailable
		}
		return nil
	})
	return key, err
}

func (m *Mutation) RevokeIntegrationKey(ctx context.Context, keyID string) (bool, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return false, err
	}
	err = withProductAuditTx(ctx, m.DB, productaudit.IntegrationKeyRevoke, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		scope, _, err := authority.lockKeyTarget(ctx, tx, keyID)
		if err != nil {
			return err
		}
		row, err := gadb.New(tx).IntKeyRevoke(ctx, gadb.IntKeyRevokeParams{
			ID: uuid.MustParse(keyID), OrganizationID: nullableIntegrationKeyOrganization(scope),
		})
		if errors.Is(err, sql.ErrNoRows) {
			target.NoChange = true
			return nil
		}
		if err != nil {
			return err
		}
		target.existing(productaudit.Target{ID: row.AuditResourceID, ParentID: row.ServiceID, OrganizationID: row.OrganizationID})
		return nil
	})
	return err == nil, err
}

func nullableIntegrationKeyOrganization(scope *uuid.UUID) uuid.NullUUID {
	if scope == nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: *scope, Valid: true}
}

func (key *IntegrationKey) Lifecycle(ctx context.Context, raw *integrationkey.IntegrationKey) (*graphql2.IntegrationKeyLifecycle, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil || raw == nil {
		return nil, integrationKeyAccessDenied()
	}
	scope, _, err := authority.keyTarget(ctx, key.DB, raw.ID)
	if err != nil {
		return nil, err
	}
	row, err := gadb.New(key.DB).IntKeyLifecycle(ctx, gadb.IntKeyLifecycleParams{
		ID: uuid.MustParse(raw.ID), OrganizationID: nullableIntegrationKeyOrganization(scope),
	})
	if err != nil {
		return nil, err
	}
	result := &graphql2.IntegrationKeyLifecycle{CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt}
	remaining := row.ExpiresAt.Sub(row.ObservedAt)
	switch {
	case row.RevokedAt.Valid:
		result.Status = graphql2.IntegrationKeyLifecycleStatusRevoked
		result.RevokedAt = &row.RevokedAt.Time
	case remaining <= 0:
		result.Status = graphql2.IntegrationKeyLifecycleStatusExpired
	case remaining <= 14*24*time.Hour:
		result.Status = graphql2.IntegrationKeyLifecycleStatusExpiring
	default:
		result.Status = graphql2.IntegrationKeyLifecycleStatusActive
	}
	if result.Status == graphql2.IntegrationKeyLifecycleStatusActive || result.Status == graphql2.IntegrationKeyLifecycleStatusExpiring {
		// Round up so a still-valid key does not report zero seconds left.
		result.RemainingSeconds = int((remaining + time.Second - 1) / time.Second)
	}
	return result, nil
}

func (key *IntegrationKey) Type(ctx context.Context, raw *integrationkey.IntegrationKey) (graphql2.IntegrationKeyType, error) {
	return graphql2.IntegrationKeyType(raw.Type), nil
}

func (key *IntegrationKey) ID(ctx context.Context, raw *integrationkey.IntegrationKey) (string, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return "", err
	}
	if _, _, err := authority.keyTarget(ctx, key.DB, raw.ID); err != nil {
		return "", err
	}
	return raw.ID, nil
}

// AuditResourceID reauthorizes even raw/cached parents. Read identity, ownership
// and type in one statement so authorization and the returned identity refer to
// the same DB record. No audit identity is stored on the serializable Key model.
func (key *IntegrationKey) AuditResourceID(ctx context.Context, raw *integrationkey.IntegrationKey) (string, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return "", err
	}
	if raw == nil {
		return "", integrationKeyAccessDenied()
	}
	id, err := uuid.Parse(raw.ID)
	if err != nil || id == uuid.Nil {
		return "", integrationKeyAccessDenied()
	}
	serviceID, err := uuid.Parse(raw.ServiceID)
	if err != nil || serviceID == uuid.Nil {
		return "", integrationKeyAccessDenied()
	}

	var actualID, auditID, actualServiceID, orgID uuid.UUID
	var kind integrationkey.Type
	err = key.DB.QueryRowContext(ctx, `
		SELECT k.id, k.audit_resource_id, k.service_id, s.organization_id, k.type
		FROM integration_keys k
		JOIN services s ON s.id = k.service_id
	`+integrationKeyNormalServiceJoin+`
		WHERE k.id = $1 AND s.organization_id <> $2
	`, id, organization.DefaultOrganizationID).Scan(&actualID, &auditID, &actualServiceID, &orgID, &kind)
	// Never expose SQL errors/parameters or distinguish missing, broken and
	// unauthorized mappings. In particular, never substitute the legacy ID.
	if err != nil || actualID != id || auditID == uuid.Nil || auditID == id ||
		actualServiceID != serviceID || orgID == uuid.Nil || orgID.String() == organization.DefaultOrganizationID || kind != raw.Type {
		return "", integrationKeyAccessDenied()
	}
	if err := validate.OneOf("Type", kind, integrationkey.TypeGeneric, integrationkey.TypeGrafana,
		integrationkey.TypeSite24x7, integrationkey.TypePrometheusAlertmanager, integrationkey.TypeEmail); err != nil {
		return "", integrationKeyAccessDenied()
	}
	if _, err := authority.targetOrganization(orgID, kind); err != nil {
		return "", integrationKeyAccessDenied()
	}
	return auditID.String(), nil
}

func (key *IntegrationKey) Href(ctx context.Context, raw *integrationkey.IntegrationKey) (string, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return "", err
	}
	_, kind, err := authority.keyTarget(ctx, key.DB, raw.ID)
	if err != nil {
		return "", err
	}
	cfg := config.FromContext(ctx)
	q := make(url.Values)
	q.Set("token", raw.ID)
	switch kind {
	case integrationkey.TypeGeneric:
		return cfg.CallbackURL("/api/v2/generic/incoming", q), nil
	case integrationkey.TypeGrafana:
		return cfg.CallbackURL("/api/v2/grafana/incoming", q), nil
	case integrationkey.TypeSite24x7:
		return cfg.CallbackURL("/api/v2/site24x7/incoming", q), nil
	case integrationkey.TypePrometheusAlertmanager:
		return cfg.CallbackURL("/api/v2/prometheusalertmanager/incoming", q), nil
	case integrationkey.TypeEmail:
		if !cfg.EmailIngressEnabled() {
			return "", nil
		}
		return "mailto:" + raw.ID + "@" + cfg.EmailIngressDomain(), nil
	}

	return "", nil
}

func (q *Query) IntegrationKeys(ctx context.Context, input *graphql2.IntegrationKeySearchOptions) (conn *graphql2.IntegrationKeyConnection, err error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return nil, err
	}
	if input == nil {
		input = &graphql2.IntegrationKeySearchOptions{}
	}

	var opts integrationkey.InKeySearchOptions
	if input.Search != nil {
		opts.Search = *input.Search
	}
	opts.Omit = input.Omit
	if input.After != nil && *input.After != "" {
		err = search.ParseCursor(*input.After, &opts)
		if err != nil {
			return conn, err
		}
	}
	if input.First != nil {
		opts.Limit = *input.First
	}
	if opts.Limit == 0 {
		opts.Limit = 15
	}

	opts.Limit++
	// Cursor state contains search criteria only; authority is a separate argument.
	var intKeys []integrationkey.IntegrationKey
	if authority.platformAdmin {
		intKeys, err = q.IntKeyStore.SearchForPlatformAdmin(ctx, &opts, *authority.home)
	} else {
		intKeys, err = q.IntKeyStore.Search(ctx, &opts, authority.home)
	}
	if err != nil {
		return nil, err
	}
	conn = new(graphql2.IntegrationKeyConnection)
	conn.PageInfo = &graphql2.PageInfo{}
	if len(intKeys) == opts.Limit {
		intKeys = intKeys[:len(intKeys)-1]
		conn.PageInfo.HasNextPage = true
	}
	if len(intKeys) > 0 {
		lastKey := intKeys[len(intKeys)-1]
		opts.After = lastKey.Name
		opts.AfterID = lastKey.SearchCursorID

		cur, err := search.Cursor(opts)
		if err != nil {
			return nil, err
		}
		conn.PageInfo.EndCursor = &cur
	}
	conn.Nodes = intKeys
	return conn, err
}
