package graphqlapp

import (
	"context"

	"github.com/google/uuid"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/validation/validate"
)

// Resolve current actor, target and configuration in the same snapshot. Project
// only state and the registered type key. No destinations or delivery records
// are materialized for this query.
const notificationHealthSQL = `
WITH current_human AS NOT MATERIALIZED (` + organization.CurrentHumanOrganizationsQuery + `),
target AS (
	SELECT target.user_id, target.classification
	FROM current_human actor
	CROSS JOIN current_human target
	WHERE actor.user_id=$1 AND actor.organization_id=$2 AND target.user_id=$3
	  AND (($4 AND actor.user_role='admin') OR
		(NOT $4 AND actor.classification='NORMAL' AND actor.organization_role='ORG_ADMIN'
		  AND target.organization_id=actor.organization_id))
)
SELECT target.classification='NORMAL', cm.id, COALESCE(cm.dest->>'Type',''),
       COALESCE(cm.disabled,false), COALESCE(cm.pending,false),
       EXISTS (SELECT 1 FROM user_notification_rules nr
	       WHERE nr.user_id=target.user_id AND target.classification='NORMAL'),
       EXISTS (SELECT 1 FROM user_notification_rules nr
	       WHERE nr.contact_method_id=cm.id AND nr.user_id=target.user_id)
FROM target
LEFT JOIN user_contact_methods cm ON cm.user_id=target.user_id AND target.classification='NORMAL'
ORDER BY cm.dest->>'Type', cm.id`

func (q *Query) UserNotificationHealth(ctx context.Context, userID string) (*graphql2.UserNotificationHealth, error) {
	authority, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return nil, err
	}
	deny := permission.NewAccessDenied("Notification health authority is required")
	home, ok := authority.HomeOrganizationID()
	platform := authority.Privileges().PlatformAdmin()
	if !ok || (!platform && (home.String() == organization.DefaultOrganizationID ||
		authority.Privileges().OrganizationRole() != organization.OrganizationRoleAdmin)) {
		return nil, deny
	}
	target, err := validate.ParseUUID("userID", userID)
	if err != nil {
		return nil, err
	}
	rows, err := q.DB.QueryContext(ctx, notificationHealthSQL, executioncontext.RepresentedUserID(authority), home, target, platform)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	health := &graphql2.UserNotificationHealth{ContactMethods: []graphql2.UserContactMethodHealth{}}
	found := false
	for rows.Next() {
		found = true
		var id uuid.NullUUID
		var typ string
		var method graphql2.UserContactMethodHealth
		if err := rows.Scan(&health.Applicable, &id, &typ, &method.Disabled, &method.Pending, &health.HasNotificationRules, &method.HasRule); err != nil {
			return nil, err
		}
		if id.Valid {
			q.describeNotificationMethod(ctx, typ, &method)
			health.ContactMethods = append(health.ContactMethods, method)
			health.HasConfiguredRoute = health.HasConfiguredRoute ||
				(method.HasRule && !method.Disabled && !method.Pending && method.Provider == graphql2.ContactMethodProviderConfigurationEnabled)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !found {
		return nil, deny
	}
	return health, nil
}

func (q *Query) describeNotificationMethod(ctx context.Context, typ string, method *graphql2.UserContactMethodHealth) {
	method.Type = "Unknown"
	method.Provider = graphql2.ContactMethodProviderConfigurationUnknown
	method.Verification = graphql2.ContactMethodVerificationHealthUnknown
	if method.Pending {
		method.Verification = graphql2.ContactMethodVerificationHealthPending
	}
	info, err := q.DestReg.TypeInfo(ctx, typ)
	if err != nil || !info.IsContactMethod() {
		return
	}
	method.Type = info.Name
	method.Provider = graphql2.ContactMethodProviderConfigurationDisabled
	if info.Enabled {
		method.Provider = graphql2.ContactMethodProviderConfigurationEnabled
	}
}
