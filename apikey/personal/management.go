package personal

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/permission"
)

const statusColumn = `CASE
	WHEN k.revoked_at IS NOT NULL THEN 'REVOKED'
	WHEN a.user_id IS NULL OR NOT (` + matchesAuthority + ` AND ` + eligible + `) THEN 'INVALIDATED'
	WHEN k.expires_at<=t.at THEN 'EXPIRED'
	WHEN k.expires_at<=t.at+interval '336 hours' THEN 'EXPIRING'
	ELSE 'ACTIVE' END`

const managementAuthority = currentAuthority + `, t AS MATERIALIZED (SELECT public.personal_key_clock() AS at)`

const managementFrom = ` FROM public.personal_graphql_api_keys k
	JOIN public.users u ON u.id=k.user_id
	LEFT JOIN authority a ON a.user_id=u.id CROSS JOIN t WHERE k.user_id=$1`

func readSelf(ctx context.Context, tx *sql.Tx) (uuid.UUID, error) {
	ec, err := executioncontext.CheckHumanAuthority(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	owner := executioncontext.RepresentedUserID(ec)
	_, err = readAuthority(ctx, tx, owner)
	return owner, err
}

// OwnKeys is the Human-only list/detail projection. The repeatable read
// snapshot makes actor eligibility and management status observe one authority.
func (s *Store) OwnKeys(ctx context.Context, keyID *uuid.UUID) ([]Key, error) {
	if _, err := executioncontext.CheckHumanAuthority(ctx); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	owner, err := readSelf(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, managementAuthority+` SELECT k.id,k.created_at,k.expires_at,`+
		statusColumn+`,k.name,k.last_used_at,k.revoked_at,
		greatest(0,ceil(extract(epoch from k.expires_at-t.at)))::integer`+
		managementFrom+` AND ($2::uuid IS NULL OR k.id=$2) ORDER BY k.created_at DESC,k.id`, owner, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]Key, 0)
	for rows.Next() {
		var k Key
		if err := rows.Scan(&k.ID, &k.CreatedAt, &k.ExpiresAt, &k.Status, &k.Name, &k.LastUsedAt, &k.RevokedAt, &k.RemainingSeconds); err != nil {
			return nil, err
		}
		result = append(result, k)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if keyID != nil && len(result) == 0 {
		return nil, permission.NewAccessDenied("Personal API Key is unavailable")
	}
	return result, nil
}

// MemberKeys is a separate minimal administrative query. No secret or
// personal metadata is selected, even for a currently authorized OrgAdmin.
func (s *Store) MemberKeys(ctx context.Context, member uuid.UUID) ([]Summary, error) {
	ec, err := executioncontext.CheckHumanAuthority(ctx)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err := readAuthority(ctx, tx, executioncontext.RepresentedUserID(ec))
	if err != nil {
		return nil, err
	}
	target, err := readAuthority(ctx, tx, member)
	if err != nil {
		return nil, err
	}
	if !mayAdminister(actor, target) {
		return nil, permission.NewAccessDenied("Personal API Key management is not allowed for this User")
	}
	rows, err := tx.QueryContext(ctx, managementAuthority+` SELECT k.id,k.created_at,k.expires_at,`+statusColumn+
		managementFrom+` ORDER BY k.created_at DESC,k.id`, member)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]Summary, 0)
	for rows.Next() {
		var key Summary
		if err := rows.Scan(&key.ID, &key.CreatedAt, &key.ExpiresAt, &key.Status); err != nil {
			return nil, err
		}
		result = append(result, key)
	}
	return result, rows.Err()
}

func IsInvalidCredential(err error) bool {
	return permission.IsPermissionError(err) || errors.Is(err, sql.ErrNoRows)
}
