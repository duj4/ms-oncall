package graphqlapp

import (
	context "context"
	"database/sql"
	"net/url"

	"github.com/google/uuid"
	"github.com/target/goalert/config"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/search"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

type IntegrationKey App

type KeyConfig App

func (a *App) IntegrationKey() graphql2.IntegrationKeyResolver { return (*IntegrationKey)(a) }
func (a *App) KeyConfig() graphql2.KeyConfigResolver           { return (*KeyConfig)(a) }

func (k *KeyConfig) OneRule(ctx context.Context, key *gadb.UIKConfigV1, ruleID string) (*gadb.UIKRuleV1, error) {
	for _, r := range key.Rules {
		if r.ID.String() == ruleID {
			return &r, nil
		}
	}

	return nil, validation.NewFieldError("RuleID", "not found")
}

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

func (q *Query) ActionInputValidate(ctx context.Context, input gadb.UIKActionV1) (bool, error) {
	err := (*App)(q).ValidateDestination(ctx, "input.dest", &input.Dest)
	if err != nil {
		return false, err
	}

	return true, nil
}

// authorizeIntegrationKey must run before token or configuration access, including
// field resolvers invoked with a raw parent. Ownership checks never lock Service.
func (a *App) authorizeIntegrationKey(ctx context.Context, dbtx gadb.DBTX, id uuid.UUID) error {
	organizationID, err := rootStoreOrganizationID(ctx)
	if err != nil {
		return err
	}
	return a.IntKeyStore.CheckOrganization(ctx, dbtx, id, organizationID)
}

func (m *Mutation) GenerateKeyToken(ctx context.Context, keyID string) (string, error) {
	id, err := validate.ParseUUID("ID", keyID)
	if err != nil {
		return "", err
	}
	if err := (*App)(m).authorizeIntegrationKey(ctx, m.DB, id); err != nil {
		return "", err
	}
	return m.IntKeyStore.GenerateToken(ctx, m.DB, id)
}

func (m *Mutation) DeleteSecondaryToken(ctx context.Context, keyID string) (bool, error) {
	id, err := validate.ParseUUID("ID", keyID)
	if err != nil {
		return false, err
	}

	if err := (*App)(m).authorizeIntegrationKey(ctx, m.DB, id); err != nil {
		return false, err
	}
	err = m.IntKeyStore.DeleteSecondaryToken(ctx, m.DB, id)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (m *Mutation) PromoteSecondaryToken(ctx context.Context, keyID string) (bool, error) {
	id, err := validate.ParseUUID("ID", keyID)
	if err != nil {
		return false, err
	}

	if err := (*App)(m).authorizeIntegrationKey(ctx, m.DB, id); err != nil {
		return false, err
	}
	err = m.IntKeyStore.PromoteSecondaryToken(ctx, m.DB, id)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (key *IntegrationKey) TokenInfo(ctx context.Context, raw *integrationkey.IntegrationKey) (*graphql2.TokenInfo, error) {
	id, err := validate.ParseUUID("ID", raw.ID)
	if err != nil {
		return nil, err
	}

	if err := (*App)(key).authorizeIntegrationKey(ctx, key.DB, id); err != nil {
		return nil, err
	}
	prim, sec, err := key.IntKeyStore.TokenHints(ctx, key.DB, id)
	if err != nil {
		return nil, err
	}

	return &graphql2.TokenInfo{
		PrimaryHint:   prim,
		SecondaryHint: sec,
	}, nil
}

func (m *Mutation) UpdateKeyConfig(ctx context.Context, input graphql2.UpdateKeyConfigInput) (bool, error) {
	err := withContextTx(ctx, m.DB, func(ctx context.Context, tx *sql.Tx) error {
		id, err := validate.ParseUUID("IntegrationKey.ID", input.KeyID)
		if err != nil {
			return err
		}

		if err := (*App)(m).authorizeIntegrationKey(ctx, tx, id); err != nil {
			return err
		}
		cfg, err := m.IntKeyStore.Config(ctx, tx, id)
		if err != nil {
			return err
		}

		if input.Rules != nil {
			cfg.Rules = input.Rules
		}

		if input.SetRule != nil {
			if input.SetRule.ID == uuid.Nil {
				// Since we don't have a rule ID, we're need to create a new rule.
				cfg.Rules = append(cfg.Rules, *input.SetRule)
			} else {
				var found bool
				for i, r := range cfg.Rules {
					if r.ID == input.SetRule.ID {
						cfg.Rules[i] = *input.SetRule
						found = true
						break
					}
				}
				if !found {
					return validation.NewFieldError("SetRule.ID", "not found")
				}
			}
		}
		if input.SetRuleActions != nil {
			var found bool
			for i, r := range cfg.Rules {
				if r.ID != input.SetRuleActions.ID {
					continue
				}

				cfg.Rules[i].Actions = input.SetRuleActions.Actions
				found = true
				break
			}
			if !found {
				return validation.NewFieldError("SetRuleActions.RuleID", "not found")
			}
		}

		if input.DeleteRule != nil {
			for i, r := range cfg.Rules {
				if r.ID.String() == *input.DeleteRule {
					cfg.Rules = append(cfg.Rules[:i], cfg.Rules[i+1:]...)
					break
				}
			}
		}
		if input.SetRuleOrder != nil {
			rules := make(map[string]gadb.UIKRuleV1, len(cfg.Rules))
			for _, r := range cfg.Rules {
				rules[r.ID.String()] = r
			}
			cfg.Rules = cfg.Rules[:0]
			for _, id := range input.SetRuleOrder {
				if r, ok := rules[id]; ok {
					cfg.Rules = append(cfg.Rules, r)
				}
			}
		}

		if input.DefaultActions != nil {
			cfg.DefaultActions = input.DefaultActions
		}

		err = m.IntKeyStore.SetConfig(ctx, tx, id, cfg)
		return err
	})
	if err != nil {
		return false, err
	}

	return true, nil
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
			ServiceID: serviceID,
			Name:      input.Name,
			Type:      integrationkey.Type(input.Type),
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

func (key *IntegrationKey) Config(ctx context.Context, raw *integrationkey.IntegrationKey) (*gadb.UIKConfigV1, error) {
	id, err := validate.ParseUUID("IntegrationKey.ID", raw.ID)
	if err != nil {
		return nil, err
	}

	if err := (*App)(key).authorizeIntegrationKey(ctx, key.DB, id); err != nil {
		return nil, err
	}
	return key.IntKeyStore.Config(ctx, key.DB, id)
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
		integrationkey.TypeSite24x7, integrationkey.TypePrometheusAlertmanager, integrationkey.TypeEmail, integrationkey.TypeUniversal); err != nil {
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
	case integrationkey.TypeUniversal:
		return cfg.CallbackURL("/api/v2/uik"), nil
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
		opts.AfterID = lastKey.ID

		cur, err := search.Cursor(opts)
		if err != nil {
			return nil, err
		}
		conn.PageInfo.EndCursor = &cur
	}
	conn.Nodes = intKeys
	return conn, err
}
