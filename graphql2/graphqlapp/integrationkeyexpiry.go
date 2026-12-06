package graphqlapp

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/target/goalert/config"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation"
)

type expiryRecipientConfig struct {
	id, orgID     uuid.UUID
	organization  bool
	addresses     []string
	homeAddresses []string
	actorAtHome   bool
	revision      int
}

func (c expiryRecipientConfig) result(policy expiryrecipient.Policy) *graphql2.IntegrationKeyExpiryRecipients {
	result := &graphql2.IntegrationKeyExpiryRecipients{
		Revision: c.revision, Recipients: make([]graphql2.IntegrationKeyExpiryRecipient, 0, len(c.addresses)),
	}
	for _, addr := range c.addresses {
		result.Recipients = append(result.Recipients, graphql2.IntegrationKeyExpiryRecipient{Address: addr, Allowed: policy.Allows(addr)})
	}
	return result
}

func expiryRecipientPolicy(ctx context.Context, cs *config.Store, tx *sql.Tx) (expiryrecipient.Policy, error) {
	// Only the parsed policy leaves this call; Platform groups and SMTP config
	// are not exposed to the resolver's caller.
	cfg, err := cs.ReadCurrent(permission.SystemContext(ctx, "IntegrationKeyExpiryPolicy"), tx)
	if err != nil {
		return expiryrecipient.Policy{}, errors.New("could not read integration key expiry policy")
	}
	return expiryrecipient.NewPolicy(cfg.IntegrationKeyExpiry.AllowedEmailDomains)
}

func expiryRecipientTarget(ctx context.Context, tx *sql.Tx, target graphql2.IntegrationKeyExpiryRecipientTarget, write bool) (expiryRecipientConfig, error) {
	a, err := integrationKeyManagementAuthority(ctx)
	if err != nil || a.system {
		return expiryRecipientConfig{}, integrationKeyAccessDenied()
	}
	ec, err := executioncontext.CheckHumanAuthority(ctx)
	if err != nil {
		return expiryRecipientConfig{}, integrationKeyAccessDenied()
	}
	id, err := uuid.Parse(target.ID)
	if err != nil || id == uuid.Nil {
		return expiryRecipientConfig{}, integrationKeyAccessDenied()
	}
	c := expiryRecipientConfig{id: id, organization: target.Scope == graphql2.IntegrationKeyExpiryRecipientScopeOrganization}
	switch target.Scope {
	case graphql2.IntegrationKeyExpiryRecipientScopeOrganization:
		query := `SELECT o.id FROM organizations o
			JOIN normal_organizations n ON n.organization_id=o.id AND n.organization_classification=o.classification
			WHERE o.id=$1 AND o.classification='NORMAL' AND (o.id=$2 OR $3)`
		if write {
			query += " FOR UPDATE OF n FOR SHARE OF o"
		}
		err = tx.QueryRowContext(ctx, query, id, *a.home, a.platformAdmin).Scan(&c.orgID)
	case graphql2.IntegrationKeyExpiryRecipientScopeService:
		query := `SELECT s.organization_id FROM services s
			JOIN escalation_policies p ON p.id=s.escalation_policy_id AND p.organization_id=s.organization_id
		` + integrationKeyNormalServiceJoin + `
			WHERE s.id=$1 AND (s.organization_id=$2 OR $3)`
		if write {
			query += " FOR UPDATE OF s FOR SHARE OF o,n,p"
		}
		err = tx.QueryRowContext(ctx, query, id, *a.home, a.platformAdmin).Scan(&c.orgID)
	default:
		return expiryRecipientConfig{}, integrationKeyAccessDenied()
	}
	if errors.Is(err, sql.ErrNoRows) {
		return expiryRecipientConfig{}, integrationKeyAccessDenied()
	}
	if err != nil {
		return expiryRecipientConfig{}, err
	}
	if _, err := a.targetOrganization(c.orgID, integrationkey.TypeGeneric); err != nil {
		return expiryRecipientConfig{}, err
	}
	human, err := organization.FindCurrentHumanOrganizationTx(ctx, tx, uuid.MustParse(ec.ActualActorID()))
	if errors.Is(err, organization.ErrNotFound) {
		return expiryRecipientConfig{}, integrationKeyAccessDenied()
	}
	if err != nil {
		return expiryRecipientConfig{}, err
	}
	if human.OrganizationID != *a.home || (human.UserRole == permission.RoleAdmin) != a.platformAdmin ||
		(!a.platformAdmin && human.Role != organization.OrganizationRoleAdmin) {
		return expiryRecipientConfig{}, integrationKeyAccessDenied()
	}
	c.actorAtHome = human.OrganizationID == c.orgID
	if c.organization {
		err = tx.QueryRowContext(ctx, `SELECT addresses,home_addresses,revision FROM organization_expiry_recipients
			WHERE organization_id=$1`, id).Scan(pq.Array(&c.addresses), pq.Array(&c.homeAddresses), &c.revision)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT addresses,home_addresses,revision FROM service_expiry_recipients
			WHERE service_id=$1 AND organization_id=$2`, id, c.orgID).Scan(pq.Array(&c.addresses), pq.Array(&c.homeAddresses), &c.revision)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	return c, err
}

func (q *Query) IntegrationKeyExpiryRecipients(ctx context.Context, target graphql2.IntegrationKeyExpiryRecipientTarget) (*graphql2.IntegrationKeyExpiryRecipients, error) {
	tx, err := q.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, errors.New("could not read integration key expiry recipients")
	}
	defer sqlutil.Rollback(ctx, "read integration key expiry recipients", tx)
	c, err := expiryRecipientTarget(ctx, tx, target, false)
	if permission.IsPermissionError(err) {
		return nil, err
	}
	if err != nil {
		return nil, errors.New("could not read integration key expiry recipients")
	}
	policy, err := expiryRecipientPolicy(ctx, q.ConfigStore, tx)
	if err != nil {
		return nil, err
	}
	return c.result(policy), nil
}

func (m *Mutation) SetIntegrationKeyExpiryRecipients(ctx context.Context, target graphql2.IntegrationKeyExpiryRecipientTarget, revision int, addresses []string) (*graphql2.IntegrationKeyExpiryRecipients, error) {
	op := productaudit.ServiceExpiryRecipientsUpdate
	if target.Scope == graphql2.IntegrationKeyExpiryRecipientScopeOrganization {
		op = productaudit.OrganizationExpiryRecipientsUpdate
	}
	var result *graphql2.IntegrationKeyExpiryRecipients
	err := withProductAuditTx(ctx, m.DB, op, func(ctx context.Context, tx *sql.Tx, audit *productAuditTarget) error {
		if _, err := tx.ExecContext(ctx, "LOCK TABLE config IN ROW SHARE MODE"); err != nil {
			return err
		}
		c, err := expiryRecipientTarget(ctx, tx, target, true)
		if err != nil {
			return err
		}
		audit.existing(productaudit.Target{ID: c.id, OrganizationID: c.orgID, Fields: 1})
		if c.revision != revision {
			return validation.NewFieldError("revision", "recipients have changed; reload and try again")
		}
		policy, err := expiryRecipientPolicy(ctx, m.ConfigStore, tx)
		if err != nil {
			return err
		}
		next, err := policy.Replace(c.addresses, addresses)
		if err != nil {
			return validation.NewFieldError("addresses", err.Error())
		}
		var homeAddresses []string
		for _, address := range next {
			if slices.Contains(c.homeAddresses, address) || (c.actorAtHome && policy.Allows(address)) {
				homeAddresses = append(homeAddresses, address)
			}
		}
		if slices.Equal(next, c.addresses) && slices.Equal(homeAddresses, c.homeAddresses) {
			audit.NoChange = true
			result = c.result(policy)
			return nil
		}
		c.addresses = next
		c.revision++
		stored := pq.Array(append([]string{}, next...))
		storedHome := pq.Array(append([]string{}, homeAddresses...))
		if c.organization {
			_, err = tx.ExecContext(ctx, `INSERT INTO organization_expiry_recipients (organization_id,addresses,home_addresses,revision)
				VALUES ($1,$2,$3,$4) ON CONFLICT (organization_id) DO UPDATE
				SET addresses=EXCLUDED.addresses, home_addresses=EXCLUDED.home_addresses, revision=EXCLUDED.revision`,
				c.id, stored, storedHome, c.revision)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO service_expiry_recipients (service_id,organization_id,addresses,home_addresses,revision)
				VALUES ($1,$2,$3,$4,$5) ON CONFLICT (service_id) DO UPDATE SET organization_id=EXCLUDED.organization_id,
				addresses=EXCLUDED.addresses, home_addresses=EXCLUDED.home_addresses, revision=EXCLUDED.revision`,
				c.id, c.orgID, stored, storedHome, c.revision)
		}
		result = c.result(policy)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
