package graphqlapp

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/config"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/search"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

type IntegrationKey App

func (a *App) IntegrationKey() graphql2.IntegrationKeyResolver { return (*IntegrationKey)(a) }

func (q *Query) IntegrationKey(ctx context.Context, id string) (*integrationkey.IntegrationKey, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil {
		return nil, err
	}
	_, key, err := authority.keyTarget(ctx, q.DB, id)
	return key, err
}

func (m *Mutation) CreateIntegrationKey(ctx context.Context, input graphql2.CreateIntegrationKeyInput) (key *integrationkey.IntegrationKey, err error) {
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
		// Validate local input before resolving the persistent Service target.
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
		scope, key, err := authority.lockKeyTarget(ctx, tx, keyID)
		if err != nil {
			return err
		}
		if permission.IsPersonalKey(ctx) {
			if err := integrationkey.CheckPersonalKeyManagementTx(ctx, tx, scope); err != nil {
				return err
			}
		}
		row, err := gadb.New(tx).IntKeyRevoke(ctx, gadb.IntKeyRevokeParams{
			ID: uuid.MustParse(key.ID), OrganizationID: nullableIntegrationKeyOrganization(scope),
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
	scope, current, err := key.currentTarget(ctx, raw)
	if err != nil {
		return nil, err
	}
	row, err := gadb.New(key.DB).IntKeyLifecycle(ctx, gadb.IntKeyLifecycleParams{
		ID: uuid.MustParse(current.ID), OrganizationID: nullableIntegrationKeyOrganization(scope),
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
	_, current, err := key.currentTarget(ctx, raw)
	if err != nil {
		return "", err
	}
	return current.AuditResourceID, nil
}

func (key *IntegrationKey) AuditResourceID(ctx context.Context, raw *integrationkey.IntegrationKey) (string, error) {
	return key.ID(ctx, raw)
}

// currentTarget reauthorizes independently of the parent resolver. In
// particular Href never trusts a supplied credential, Service or type.
func (key *IntegrationKey) currentTarget(ctx context.Context, raw *integrationkey.IntegrationKey) (*uuid.UUID, *integrationkey.IntegrationKey, error) {
	authority, err := integrationKeyManagementAuthority(ctx)
	if err != nil || raw == nil {
		return nil, nil, integrationKeyAccessDenied()
	}
	scope, current, err := authority.keyTarget(ctx, key.DB, raw.AuditResourceID)
	if err != nil {
		return nil, nil, err
	}
	if current.ID != raw.ID || current.ServiceID != raw.ServiceID || current.Type != raw.Type {
		return nil, nil, integrationKeyAccessDenied()
	}
	return scope, current, nil
}

func (key *IntegrationKey) Href(ctx context.Context, raw *integrationkey.IntegrationKey) (string, error) {
	_, current, err := key.currentTarget(ctx, raw)
	if err != nil {
		return "", err
	}
	cfg := config.FromContext(ctx)
	q := make(url.Values)
	q.Set("token", current.ID)
	switch current.Type {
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
		return "mailto:" + current.ID + "@" + cfg.EmailIngressDomain(), nil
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
		opts.AfterID, err = managementPageAnchor(*input.After, "integration-key-v1:")
		if err != nil {
			return nil, err
		}
	}
	if input.First != nil {
		opts.Limit = *input.First
	}
	if opts.Limit == 0 {
		opts.Limit = 15
	}

	if err := validate.Range("First", opts.Limit, 1, search.MaxResults-1); err != nil {
		return nil, err
	}
	opts.Limit++
	// The anchor is resolved again among candidates eligible for the current filters and authority.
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
		cursor := "integration-key-v1:" + intKeys[len(intKeys)-1].AuditResourceID
		conn.PageInfo.EndCursor = &cursor
	}
	conn.Nodes = intKeys
	return conn, err
}

// Only a versioned non-secret anchor is accepted. Search arguments are taken
// from the current request, never from client-supplied pagination state.
func managementPageAnchor(cursor, prefix string) (string, error) {
	raw, ok := strings.CutPrefix(cursor, prefix)
	id, err := uuid.Parse(raw)
	if !ok || err != nil || id == uuid.Nil || raw != id.String() {
		return "", validation.NewFieldError("Cursor", "invalid cursor; restart pagination")
	}
	return raw, nil
}
