package graphqlapp

import "github.com/target/goalert/permission"

// Each allowed field still resolves its original persistent targets with a
// typed, scoped principal. Account authority, diagnostics, and secret outputs
// require their independently authorized source.
func allowPersonalOperation(object, field string) error {
	switch object {
	case "Query":
		switch field {
		case "currentOrganizationContext", "manageableOrganizations",
			"user", "users", "userNotificationHealth", "userContactMethod", "userOverride", "userOverrides",
			"alert", "alerts", "service", "services", "schedule", "schedules",
			"rotation", "rotations", "escalationPolicy", "escalationPolicies",
			"calcRotationHandoffTimes", "timeZones", "integrationKeyTypes",
			"integrationKey", "integrationKeys", "labels", "labelKeys", "labelValues",
			"destinationTypes", "destinationFieldSearch", "destinationFieldValidate",
			"destinationFieldValueName", "destinationDisplayInfo", "actionInputValidate",
			"experimentalFlags", "systemLimits", "deletionPreview", "previewUpdateService",
			"previewUpdateEscalationPolicy", "previewUpdateEscalationPolicyStep", "previewUpdateScheduleTarget",
			"previewUpdateRotation", "previewSetTemporarySchedule", "previewClearTemporarySchedules":
			return nil
		}
	case "Mutation":
		switch field {
		case "revokePersonalKey", "revokeIntegrationKey", "deleteSecondaryToken", "promoteSecondaryToken", "updateKeyConfig",
			"updateAlerts",
			"createUserOverride", "updateUserOverride", "setFavorite", "updateUser",
			"createUserContactMethod", "updateUserContactMethod", "createUserNotificationRule",
			"sendContactMethodVerification", "verifyContactMethod", "testContactMethod",
			"createService", "updateService", "setLabel", "createEscalationPolicy",
			"createEscalationPolicyStep", "updateEscalationPolicy", "updateEscalationPolicyStep",
			"createSchedule", "updateSchedule", "updateScheduleTarget", "setTemporarySchedule",
			"clearTemporarySchedules", "setScheduleOnCallNotificationRules", "createRotation", "updateRotation",
			"deleteAll":
			return nil
		}
	}
	return permission.NewAccessDenied("operation is outside approved Personal API Key delegation")
}

func personalField(object, field string) error {
	switch object {
	case "User":
		switch field {
		case "sessions", "authSubjects", "calendarSubscriptions":
			return permission.NewAccessDenied("field requires a Human session")
		}
	case "Alert":
		if field == "noiseReason" {
			return permission.NewAccessDenied("alert feedback is outside approved Personal API Key delegation")
		}
	case "IntegrationKey":
		switch field {
		case "id", "href", "tokenInfo":
			return permission.NewAccessDenied("credential material requires a Human session")
		}
	}
	return nil
}
