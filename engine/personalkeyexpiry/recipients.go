package personalkeyexpiry

import (
	"context"
	"crypto/sha256"
	"database/sql"

	"github.com/google/uuid"
	"github.com/target/goalert/integrationkey/expiryrecipient"
)

func destinationDigest(key uuid.UUID, address string) [32]byte {
	data := append([]byte("personal-key-expiry\x00"), key[:]...)
	return sha256.Sum256(append(data, address...))
}

// eachEmail reads the Owner's verified and enabled SMTP contact methods solely
// for reminder delivery. Lock matching rows for the send admission transaction.
func eachEmail(ctx context.Context, tx *sql.Tx, owner uuid.UUID, policy expiryrecipient.Policy, lock bool, visit func(string) bool) error {
	query := `SELECT dest->'Args'->>'email_address' FROM user_contact_methods
		WHERE user_id=$1 AND NOT pending AND NOT disabled AND dest->>'Type'='builtin-smtp-email'
		AND jsonb_typeof(dest->'Args'->'email_address')='string' ORDER BY id`
	if lock {
		query += " FOR SHARE SKIP LOCKED"
	}
	rows, err := tx.QueryContext(ctx, query, owner)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		if address, ok := expiryrecipient.Normalize(raw); ok && policy.Allows(address) && visit(address) {
			return nil
		}
	}
	return rows.Err()
}
