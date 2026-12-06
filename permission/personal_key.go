package permission

import (
	"context"

	"github.com/google/uuid"
)

type personalKeyAuthorityKey struct{}

type personalKeyAuthority struct {
	id, owner     uuid.UUID
	platformAdmin bool
}

// PersonalKeyContext supplies the represented User for existing owner checks.
// The source identifies the actual Machine, and Admin never treats it as a
// legacy administrator. Only scoped business checks may use BusinessAdmin.
func PersonalKeyContext(ctx context.Context, id, owner uuid.UUID, platformAdmin bool) context.Context {
	ctx = UserSourceContext(ctx, owner.String(), RoleUser, &SourceInfo{Type: SourceTypePersonalKey, ID: id.String()})
	return context.WithValue(ctx, personalKeyAuthorityKey{}, personalKeyAuthority{id: id, owner: owner, platformAdmin: platformAdmin})
}

func IsPersonalKey(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	src := Source(ctx)
	return src != nil && src.Type == SourceTypePersonalKey
}

// PersonalKeyOwner supplies the represented owner of an authenticated Personal
// Key. It validates the binding before returning an owner for business checks.
func PersonalKeyOwner(ctx context.Context) (uuid.UUID, bool) {
	if !IsPersonalKey(ctx) || !All(ctx) || !User(ctx) || System(ctx) || Service(ctx) || Team(ctx) || Admin(ctx) {
		return uuid.Nil, false
	}
	value, ok := ctx.Value(personalKeyAuthorityKey{}).(personalKeyAuthority)
	if !ok || value.id == uuid.Nil || value.owner == uuid.Nil ||
		Source(ctx).ID != value.id.String() || UserID(ctx) != value.owner.String() {
		return uuid.Nil, false
	}
	return value.owner, true
}

// BusinessAdmin is for paths with their own explicit target/relationship
// checks. It does not authorize Human-only operations or credential issuance.
func BusinessAdmin(ctx context.Context) bool {
	if _, ok := PersonalKeyOwner(ctx); ok {
		return ctx.Value(personalKeyAuthorityKey{}).(personalKeyAuthority).platformAdmin
	}
	return Admin(ctx)
}

// CheckCredentialIssuer preserves existing issuers and excludes a Personal Key
// before any new authentication material is derived or written.
func CheckCredentialIssuer(ctx context.Context) error {
	if IsPersonalKey(ctx) {
		return NewAccessDenied("Personal API keys cannot issue credentials")
	}
	return nil
}

const PersonalKeyAuthoritySource = "personal_key_current_local_authority"

// ValidLocalAuditActor checks the attribution binding for a verified local Human
// or Personal Key. Operation and target authority are checked separately.
func ValidLocalAuditActor(kind, source string, id, represented uuid.UUID) bool {
	switch kind {
	case "human":
		return id != uuid.Nil && represented == uuid.Nil && source == "current_local_user_organization_at_admission"
	case "machine":
		return id != uuid.Nil && represented != uuid.Nil && id != represented && source == PersonalKeyAuthoritySource
	default:
		return false
	}
}
