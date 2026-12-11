package graphqlapp

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
)

type humanAdmission uint8

const (
	invalidHumanAuthority humanAdmission = iota
	nonHumanAdmission
	validNormalHuman
	validDefaultHuman
)

// Missing authority never changes an authenticated Human into a legacy caller.
// Non-Human compatibility is selected only by server-owned authentication
// metadata; admission itself grants no resolver or Store permissions.
func humanOperationAdmission(ctx context.Context) (humanAdmission, error) {
	deny := permission.NewAccessDenied("current Human authority is required")
	if ctx == nil {
		return invalidHumanAuthority, deny
	}
	source := permission.Source(ctx)
	if permission.IsPersonalKey(ctx) || auth.RequesterFromContext(ctx) != nil || executioncontext.ExecutionContextFromContext(ctx) != nil ||
		(source != nil && source.Type == permission.SourceTypeAuthProvider) {
		ec, err := executioncontext.CheckBusinessAuthority(ctx)
		if err != nil {
			return invalidHumanAuthority, err
		}
		home, ok := ec.HomeOrganizationID()
		if !ok {
			return invalidHumanAuthority, deny
		}
		if home.String() == organization.DefaultOrganizationID {
			return validDefaultHuman, nil
		}
		return validNormalHuman, nil
	}
	if permission.System(ctx) {
		return nonHumanAdmission, nil
	}
	if source != nil {
		switch source.Type {
		case permission.SourceTypeNotificationCallback, permission.SourceTypeIntegrationKey,
			permission.SourceTypeContactMethod, permission.SourceTypeHeartbeat,
			permission.SourceTypeNotificationChannel, permission.SourceTypeCalendarSubscription,
			permission.SourceTypeGQLAPIKey:
			if source.ID != "" && permission.All(ctx) {
				return nonHumanAdmission, nil
			}
		}
		return invalidHumanAuthority, deny
	}
	if !permission.All(ctx) && permission.UserID(ctx) == "" && !permission.Service(ctx) && !permission.Team(ctx) {
		return nonHumanAdmission, nil // anonymous/public fields retain their own checks
	}
	return invalidHumanAuthority, deny
}

// Default admission is identity evidence, not a grant to legacy resolvers
// which only check permission.User/Admin. Keep its new API surface bounded;
// each allowed operation still performs its own target and relationship checks.
func defaultHumanOperation(ctx context.Context, object, field string, args map[string]interface{}) error {
	if object != "Query" && object != "Mutation" && object != "Subscription" {
		return nil
	}
	state, err := humanOperationAdmission(ctx)
	if err != nil {
		return err
	}
	if permission.IsPersonalKey(ctx) {
		if err := allowPersonalOperation(object, field); err != nil {
			return err
		}
	}
	if state != validDefaultHuman {
		return nil
	}
	current, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return err
	}
	if object == "Query" && field == "currentOrganizationContext" {
		return nil
	}
	deny := permission.NewAccessDenied("operation is outside approved Default management")
	if !current.Privileges().PlatformAdmin() {
		return deny
	}
	switch object {
	case "Query":
		switch field {
		case "onCallDirectoryAccess", "onCallDirectoryOrganizations", "onCallDirectory", "onCallDirectoryPlatformSettings":
			return nil // Dedicated Human Directory roots revalidate the precise capability.
		case "userNotificationHealth":
			return nil // The resolver checks current administrator authority and target.
		case "personalKeys", "personalKey":
			return nil // owner-only Personal Key management revalidates the real Human
		case "integrationKeyExpiryRecipients":
			return nil // resolver corroborates the Normal target
		case "alert", "alerts":
			return nil // Resolvers authorize the actual Alert targets.
		case "messageLogs", "debugMessages", "alertNotificationEvidence":
			return nil // platform diagnostics
		case "deletionPreview", "previewUpdateService", "previewUpdateEscalationPolicy", "previewUpdateEscalationPolicyStep", "previewUpdateScheduleTarget", "previewSetTemporarySchedule", "previewClearTemporarySchedules":
			return nil // previews for existing approved Normal-target management mutations
		case "manageableOrganizations", "service", "services", "escalationPolicy", "escalationPolicies", "schedule", "schedules", "rotation", "rotations", "user", "users", "userOverrides", "integrationKey", "integrationKeyTypes", "destinationTypes", "destinationFieldSearch", "destinationFieldValidate", "destinationFieldValueName", "destinationDisplayInfo", "timeZones", "calcRotationHandoffTimes", "experimentalFlags", "systemLimits":
			return nil
		case "config", "configHints":
			return nil // Default PA reads public UI config and the approved retention setting.

		}
	case "Mutation":
		switch field {
		case "createAlert", "updateAlerts", "updateAlertsByService", "escalateAlerts", "setAlertNoiseReason":
			return nil // Resolvers authorize the actual Alert targets.
		case "setConfig":
			if input, ok := args["input"].([]graphql2.ConfigValueInput); ok && len(input) == 1 && input[0].ID == "Maintenance.AlertCleanupDays" {
				return nil
			}
		case "setOnCallDirectoryPlatformSettings":
			return nil // The resolver revalidates the actual current PlatformAdmin.
		case "createPersonalKey", "revokePersonalKey":
			return nil // the Store revalidates current Key management authority
		case "setIntegrationKeyExpiryRecipients":
			return nil // resolver corroborates the Normal target
		case "createService", "createEscalationPolicy", "createSchedule", "createRotation", "updateService", "updateEscalationPolicy", "updateSchedule", "updateRotation", "createEscalationPolicyStep", "updateEscalationPolicyStep", "updateScheduleTarget", "deleteAll", "setTemporarySchedule", "clearTemporarySchedules", "setScheduleOnCallNotificationRules", "createIntegrationKey", "createUserContactMethod", "updateUserContactMethod", "createUserNotificationRule", "sendContactMethodVerification", "verifyContactMethod", "updateUser", "createBasicAuth", "updateBasicAuth", "addAuthSubject", "deleteAuthSubject":
			return nil
		}
	}
	return deny
}

func isDefaultHuman(ctx context.Context) (bool, error) {
	state, err := humanOperationAdmission(ctx)
	return state == validDefaultHuman, err
}

// The new Default PA compatibility path may manage already approved Normal
// target Users. It does not create Default recovery/self-service privileges.
func authorizeDefaultUserTarget(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := authorizeDefaultUserTargetSnapshot(ctx, tx, id)
	return err
}

// authorizeDefaultUserTargetSnapshot retains the existing User and locked Normal
// Organization for Default PA operations. Other callers still rely on their
// existing Store authorization and receive an empty snapshot here.
func authorizeDefaultUserTargetSnapshot(ctx context.Context, tx *sql.Tx, id string) (productaudit.Target, error) {
	isDefault, err := isDefaultHuman(ctx)
	if err != nil || !isDefault {
		return productaudit.Target{}, err
	}
	ec, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return productaudit.Target{}, err
	}
	if !ec.Privileges().PlatformAdmin() || tx == nil {
		return productaudit.Target{}, permission.NewAccessDenied("Normal User management authority is required")
	}
	home := uuid.MustParse(organization.DefaultOrganizationID)
	org, err := contactMethodTargetOrganization(ctx, tx, id, &home, true)
	if err != nil {
		return productaudit.Target{}, err
	}
	owner := uuid.MustParse(id)
	return productaudit.Target{ID: owner, OwnerID: owner, OrganizationID: *org}, nil
}
