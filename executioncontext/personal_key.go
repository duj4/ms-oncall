package executioncontext

import (
	"context"

	"github.com/google/uuid"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
)

var personalKeySource = permission.SourceTypePersonalKey.String()

// WithPersonalKey installs the verified, request-bound Machine authority.
// Only authentication code may construct it from the persistent key join.
func WithPersonalKey(ctx context.Context, id uuid.UUID, current organization.CurrentHumanOrganization) (context.Context, error) {
	if id == uuid.Nil || current.UserID == uuid.Nil || auth.RequesterFromContext(ctx) != nil ||
		(current.UserRole != permission.RoleUser && current.UserRole != permission.RoleAdmin) {
		return nil, errInvalidExecutionContext
	}
	platform := current.UserRole == permission.RoleAdmin
	mode := AuthorityModeOrganizationScoped
	home := &current.OrganizationID
	switch current.Classification {
	case organization.ClassificationNormal:
	case organization.ClassificationDefault:
		if !platform || current.OrganizationID.String() != organization.DefaultOrganizationID {
			return nil, errInvalidExecutionContext
		}
		mode, home = AuthorityModePlatformGlobal, nil
	default:
		return nil, errInvalidExecutionContext
	}
	value, err := newExecutionContext(executionContextSpec{
		representedHumanID: current.UserID,
		principalKind:      PrincipalKindMachine, principalID: id.String(), actualActorID: id.String(),
		authenticationSourceType: personalKeySource, authenticationSourceID: id.String(),
		organizationRole: current.Role, platformAdmin: platform,
		authorityMode: mode, effectiveOrganizationID: home,
	})
	if err != nil {
		return nil, err
	}
	ctx = permission.PersonalKeyContext(ctx, id, current.UserID, platform)
	return WithExecutionContext(ctx, value), nil
}

// CheckBusinessAuthority validates a real Human or a typed Personal Key. Each
// caller still authorizes its own operation and persistent target.
func CheckBusinessAuthority(ctx context.Context) (*ExecutionContext, error) {
	if !permission.IsPersonalKey(ctx) {
		return CheckHumanAuthority(ctx)
	}
	return CheckPersonalKeyAuthority(ctx)
}

func CheckPersonalKeyAuthority(ctx context.Context) (*ExecutionContext, error) {
	owner, ok := permission.PersonalKeyOwner(ctx)
	ec := ExecutionContextFromContext(ctx)
	represented, hasOwner := RepresentedHumanID(ec)
	if !ok || !hasOwner || represented != owner || ec.PrincipalKind() != PrincipalKindMachine ||
		auth.RequesterFromContext(ctx) != nil ||
		ec.AuthenticationSource().Type() != personalKeySource ||
		ec.AuthenticationSource().ID() != permission.Source(ctx).ID ||
		ec.Privileges().PlatformAdmin() != permission.BusinessAdmin(ctx) {
		return nil, permission.NewAccessDenied("current Personal API Key authority is required")
	}
	return ec, nil
}

// RepresentedUserID is the trusted User for either business actor.
func RepresentedUserID(c *ExecutionContext) uuid.UUID {
	if id, ok := RepresentedHumanID(c); ok {
		return id
	}
	if c.PrincipalKind() == PrincipalKindHuman {
		return uuid.MustParse(c.PrincipalID())
	}
	return uuid.Nil
}
