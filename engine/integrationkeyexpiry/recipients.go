package integrationkeyexpiry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/target/goalert/config"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/organization"
)

func destinationDigest(key uuid.UUID, address string) [32]byte {
	return sha256.Sum256(append(key[:], address...))
}

func digestMatches(key uuid.UUID, address string, digest []byte) bool {
	candidate := destinationDigest(key, address)
	return bytes.Equal(candidate[:], digest)
}

func eachRecipient(ctx context.Context, tx *sql.Tx, cfg config.Config, policy expiryrecipient.Policy, k target, visit func(string, uuid.UUID) (bool, error)) error {
	uik := k.kind == integrationkey.TypeUniversal
	var serviceAddresses, orgAddresses []string
	err := tx.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT CASE WHEN $3 THEN home_addresses ELSE addresses END FROM service_expiry_recipients WHERE service_id=$1 AND organization_id=$2), ARRAY[]::text[]),
		COALESCE((SELECT CASE WHEN $3 THEN home_addresses ELSE addresses END FROM organization_expiry_recipients WHERE organization_id=$2), ARRAY[]::text[])`,
		k.serviceID, k.orgID, uik).Scan(pq.Array(&serviceAddresses), pq.Array(&orgAddresses))
	if err != nil {
		return err
	}
	groups := [][]string{serviceAddresses, orgAddresses}
	if !uik {
		groups = append(groups, cfg.IntegrationKeyExpiry.PlatformRecipients)
	}
	eligible := func(address string, methodID uuid.UUID) (bool, error) {
		address, ok := expiryrecipient.Normalize(address)
		if !ok || !policy.Allows(address) {
			return false, nil
		}
		return visit(address, methodID)
	}
	for _, group := range groups {
		for _, address := range group {
			if stop, err := eligible(address, uuid.Nil); stop || err != nil {
				return err
			}
		}
	}
	rows, err := organization.OpenCurrentAdministratorEmails(ctx, tx, k.orgID, uik)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var address string
		var methodID uuid.UUID
		if err := rows.Scan(&methodID, &address); err != nil {
			return err
		}
		if stop, err := eligible(address, methodID); stop || err != nil {
			return err
		}
	}
	return rows.Err()
}
