package personal

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
)

// ExpiryTarget contains the non-secret identity and timing needed for an expiry
// reminder. Keeping the query here shares the credential's authority predicate.
type ExpiryTarget struct {
	ID, Owner        uuid.UUID
	Created, Expires time.Time
	Observed         time.Time
	Current          bool
}

const expiryAuthority = `
	FROM public.personal_graphql_api_keys k
	JOIN public.users u ON u.id=k.user_id
	JOIN authority a ON a.user_id=u.id`

// ExpiryTargets returns a bounded cursor page of eligible keys using one
// PostgreSQL time sample. Delivery always revalidates the result.
func ExpiryTargets(ctx context.Context, tx *sql.Tx, after time.Time, afterID uuid.UUID, limit int) ([]ExpiryTarget, error) {
	rows, err := tx.QueryContext(ctx, currentAuthority+`,
		t AS MATERIALIZED (SELECT public.personal_key_clock() AS at)
		SELECT k.id,k.expires_at`+expiryAuthority+`
		CROSS JOIN t
		WHERE k.revoked_at IS NULL AND k.created_at<=t.at
		AND k.expires_at>t.at AND k.expires_at<=t.at+interval '336 hours'
		AND (k.expires_at,k.id)>($1,$2)
		AND `+matchesAuthority+` AND `+eligible+`
		ORDER BY k.expires_at,k.id LIMIT $3`, after, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []ExpiryTarget
	for rows.Next() {
		var key ExpiryTarget
		if err := rows.Scan(&key.ID, &key.Expires); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// LockExpiryTarget orders locks like key management and user deletion. The
// authority check follows the Owner row lock: authority-changing assignment
// writes advance the version of that same row in their transaction.
func LockExpiryTarget(ctx context.Context, tx *sql.Tx, id uuid.UUID, skipLocked bool) (ExpiryTarget, error) {
	lock := ""
	if skipLocked {
		lock = " SKIP LOCKED"
	}
	key := ExpiryTarget{ID: id}
	err := tx.QueryRowContext(ctx, `SELECT u.id FROM public.personal_graphql_api_keys k
		JOIN public.users u ON u.id=k.user_id WHERE k.id=$1 FOR SHARE OF u`+lock, id).Scan(&key.Owner)
	if err != nil {
		return key, err
	}
	err = tx.QueryRowContext(ctx, `SELECT k.created_at,k.expires_at FROM public.personal_graphql_api_keys k
		WHERE k.id=$1 AND k.user_id=$2 FOR SHARE OF k`+lock, id, key.Owner).Scan(&key.Created, &key.Expires)
	if err != nil {
		return key, err
	}
	err = tx.QueryRowContext(ctx, currentAuthority+`,
		t AS MATERIALIZED (SELECT public.personal_key_clock() AS at)
		SELECT t.at, EXISTS (SELECT 1`+expiryAuthority+`
			WHERE k.id=$1 AND k.revoked_at IS NULL AND k.created_at<=t.at
			AND k.expires_at>t.at AND `+matchesAuthority+` AND `+eligible+`)
		FROM t`, id).Scan(&key.Observed, &key.Current)
	return key, err
}
