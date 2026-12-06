// Package personal owns credentials for an individual Human's delegated
// GraphQL access and their separate, non-secret management identity.
package personal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/validation/validate"
)

const tokenPrefix = "msopk1_"
const DefaultLifetimeDays = 90
const MaxLifetimeDays = 180

var errInvalid = permission.Unauthorized()

type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

type Status string

const (
	Active      Status = "ACTIVE"
	Expiring    Status = "EXPIRING"
	Expired     Status = "EXPIRED"
	Revoked     Status = "REVOKED"
	Invalidated Status = "INVALIDATED"
)

type Summary struct {
	ID        uuid.UUID
	CreatedAt time.Time
	ExpiresAt time.Time
	Status    Status
}

type Key struct {
	Summary
	Name             string
	RemainingSeconds int
	LastUsedAt       *time.Time
	RevokedAt        *time.Time
}

func digestToken(token string) ([sha256.Size]byte, bool) {
	var digest [sha256.Size]byte
	encoded, ok := strings.CutPrefix(token, tokenPrefix)
	if !ok || len(encoded) != base64.RawURLEncoding.EncodedLen(32) {
		return digest, false
	}
	var data [32]byte
	defer clear(data[:])
	n, err := base64.RawURLEncoding.Strict().Decode(data[:], []byte(encoded))
	if err != nil || n != len(data) {
		return digest, false
	}
	return sha256.Sum256(data[:]), true
}

const currentAuthority = `WITH authority AS (` + organization.CurrentHumanOrganizationsQuery + `)`

const matchesAuthority = `k.authority_version=u.personal_key_authority_version
	AND k.home_organization_id=a.organization_id AND k.organization_role=a.organization_role
	AND k.platform_admin=(a.user_role='admin')`

const eligible = `(a.classification='NORMAL' OR a.user_role='admin')`

// authorize matches the digest and reads the complete authority under one
// statement snapshot. No cache or follow-up read confers request authority.
func (s *Store) authorize(ctx context.Context, token string) (context.Context, uuid.UUID, time.Time, error) {
	digest, ok := digestToken(token)
	if !ok {
		return nil, uuid.Nil, time.Time{}, errInvalid
	}
	var (
		id        uuid.UUID
		current   organization.CurrentHumanOrganization
		admitted  time.Time
		persisted []byte
	)
	err := s.db.QueryRowContext(ctx, currentAuthority+`,
		t AS MATERIALIZED (SELECT public.personal_key_clock() AS admitted_at)
		SELECT k.id,k.token_digest,a.user_id,a.user_role,a.organization_id,a.classification,a.organization_role,t.admitted_at
		FROM public.personal_graphql_api_keys k
		JOIN public.users u ON u.id=k.user_id
		JOIN authority a ON a.user_id=u.id
		CROSS JOIN t
		WHERE k.token_digest=$1 AND k.revoked_at IS NULL AND k.created_at<=t.admitted_at AND k.expires_at>t.admitted_at
		AND `+matchesAuthority+` AND `+eligible, digest[:]).Scan(
		&id, &persisted, &current.UserID, &current.UserRole, &current.OrganizationID,
		&current.Classification, &current.Role, &admitted)
	if err != nil {
		return nil, uuid.Nil, time.Time{}, err
	}
	if subtle.ConstantTimeCompare(digest[:], persisted) != 1 {
		return nil, uuid.Nil, time.Time{}, errInvalid
	}
	ctx, err = executioncontext.WithPersonalKey(ctx, id, current)
	return ctx, id, admitted, err
}

// recordUse records a trusted admission time, at most once in five minutes.
// This write touches only the key row and has no part in request admission.
func (s *Store) recordUse(ctx context.Context, id uuid.UUID, admitted time.Time) {
	_, _ = s.db.ExecContext(ctx, `UPDATE public.personal_graphql_api_keys SET last_used_at=$2
		WHERE id=$1 AND (last_used_at IS NULL OR last_used_at<=$2::timestamptz-interval '5 minutes')`, id, admitted)
}

type authority struct {
	organization.CurrentHumanOrganization
	version int64
}

func readAuthority(ctx context.Context, tx *sql.Tx, id uuid.UUID) (authority, error) {
	var a authority
	err := tx.QueryRowContext(ctx, currentAuthority+`
		SELECT a.user_id,a.user_role,a.organization_id,a.classification,a.organization_role,u.personal_key_authority_version
		FROM authority a JOIN public.users u ON u.id=a.user_id WHERE a.user_id=$1 AND `+eligible, id).Scan(
		&a.UserID, &a.UserRole, &a.OrganizationID, &a.Classification, &a.Role, &a.version)
	if errors.Is(err, sql.ErrNoRows) {
		err = permission.NewAccessDenied("current Personal API Key management authority is required")
	}
	return a, err
}

// lockUsers orders locks consistently for issue/revoke. Assignment writes
// update the same User row, and a separate READ COMMITTED query observes the
// result after a lock wait.
func lockUsers(ctx context.Context, tx *sql.Tx, actor, target uuid.UUID) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM public.users WHERE id IN ($1,$2)
		ORDER BY id FOR NO KEY UPDATE`, actor, target)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (a authority) audit(key uuid.UUID) productaudit.Actor {
	actor, represented := a.UserID, uuid.Nil
	if key != uuid.Nil {
		actor, represented = key, a.UserID
	}
	return productaudit.ActorFromCurrentAuthority(actor, represented, a.OrganizationID, a.Role, a.UserRole == permission.RoleAdmin)
}

func (s *Store) Create(ctx context.Context, name string, requestedDays *int) (Key, string, error) {
	if err := permission.CheckCredentialIssuer(ctx); err != nil {
		return Key{}, "", err
	}
	ec, err := executioncontext.CheckHumanAuthority(ctx)
	if err != nil {
		return Key{}, "", err
	}
	owner := executioncontext.RepresentedUserID(ec)
	name = strings.TrimSpace(name)
	if err := validate.Text("name", name, 1, 100); err != nil {
		return Key{}, "", err
	}
	days := DefaultLifetimeDays
	if requestedDays != nil {
		days = *requestedDays
	}
	if err := validate.Range("lifetimeDays", days, 1, MaxLifetimeDays); err != nil {
		return Key{}, "", err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Key{}, "", err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockUsers(ctx, tx, owner, owner); err != nil {
		return Key{}, "", err
	}
	a, err := readAuthority(ctx, tx, owner)
	if err != nil {
		return Key{}, "", err
	}

	result := Key{Summary: Summary{ID: uuid.New(), Status: Active}, Name: name, RemainingSeconds: days * 86400}
	if days <= 14 {
		result.Status = Expiring
	}
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	defer clear(raw[:])
	digest := sha256.Sum256(raw[:])
	err = tx.QueryRowContext(ctx, `WITH timestamp AS MATERIALIZED (SELECT public.personal_key_clock() AS at)
		INSERT INTO public.personal_graphql_api_keys
		(id,user_id,token_digest,home_organization_id,organization_role,platform_admin,authority_version,name,created_at,expires_at)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,at,at+$9*interval '24 hours' FROM timestamp
		RETURNING created_at,expires_at`, result.ID, owner, digest[:], a.OrganizationID, a.Role,
		a.UserRole == permission.RoleAdmin, a.version, name, days).Scan(&result.CreatedAt, &result.ExpiresAt)
	if err != nil {
		return Key{}, "", err
	}
	if err = appendAudit(ctx, tx, productaudit.PersonalKeyCreate, a.audit(uuid.Nil), result.ID, a.OrganizationID, owner); err != nil {
		return Key{}, "", err
	}
	if err, _ := productaudit.Commit(ctx, tx); err != nil {
		return Key{}, "", productaudit.ErrCommitUnknown
	}
	return result, tokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func appendAudit(ctx context.Context, tx *sql.Tx, op productaudit.Operation, actor productaudit.Actor, id, org, owner uuid.UUID) error {
	return productaudit.Append(ctx, tx, productaudit.Event{
		Operation: op, Actor: actor, Correlation: productaudit.CorrelationFor(ctx),
		Target: productaudit.Target{ID: id, OrganizationID: org, OwnerID: owner}, Outcome: "committed", Reason: "applied",
	})
}

func (s *Store) Revoke(ctx context.Context, key, owner uuid.UUID) error {
	ec, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return err
	}
	actorID := executioncontext.RepresentedUserID(ec)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockUsers(ctx, tx, actorID, owner); err != nil {
		return err
	}
	actor, err := readAuthority(ctx, tx, actorID)
	if err != nil {
		return err
	}
	var actorKey uuid.UUID
	if permission.IsPersonalKey(ctx) {
		actorKey = uuid.MustParse(ec.ActualActorID())
		var verified uuid.UUID
		err := tx.QueryRowContext(ctx, `SELECT id FROM public.personal_graphql_api_keys
			WHERE id=$1 AND user_id=$2 AND authority_version=$3 AND revoked_at IS NULL
				AND created_at<=clock_timestamp() AND expires_at>clock_timestamp() FOR UPDATE`,
			actorKey, actorID, actor.version).Scan(&verified)
		if errors.Is(err, sql.ErrNoRows) {
			return errInvalid
		}
		if err != nil {
			return err
		}
	}
	target := actor
	if actorID != owner {
		target, err = readAuthority(ctx, tx, owner)
		if err != nil {
			return err
		}
		if !mayAdminister(actor, target) {
			return permission.NewAccessDenied("Personal API Key management is not allowed for this User")
		}
	}

	var revoked bool
	err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL
		FROM public.personal_graphql_api_keys WHERE id=$1 AND user_id=$2 FOR UPDATE`, key, owner).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return permission.NewAccessDenied("Personal API Key is unavailable")
	}
	if err != nil || revoked {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE public.personal_graphql_api_keys
		SET revoked_at=greatest(public.personal_key_clock(),created_at) WHERE id=$1`, key)
	if err != nil {
		return err
	}
	if err := appendAudit(ctx, tx, productaudit.PersonalKeyRevoke, actor.audit(actorKey), key, target.OrganizationID, owner); err != nil {
		return err
	}
	if err, _ := productaudit.Commit(ctx, tx); err != nil {
		return productaudit.ErrCommitUnknown
	}
	return nil
}

func mayAdminister(actor, target authority) bool {
	return actor.UserID != target.UserID && actor.Classification == organization.ClassificationNormal &&
		actor.Role == organization.OrganizationRoleAdmin && actor.UserRole != permission.RoleAdmin &&
		target.Role == organization.OrganizationRoleMember && target.UserRole == permission.RoleUser &&
		actor.OrganizationID == target.OrganizationID
}
