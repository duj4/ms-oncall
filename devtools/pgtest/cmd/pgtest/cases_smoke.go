//go:build unix

package main

import "strings"

// These are the finite inputs of the tables, loops and helpers in the
// corresponding test files. Each dimension is one t.Run call. Include
// branches after fallible setup, even if setup currently fails.
func (s *suiteSpec) requireSmokeTables() {
	names := strings.Fields
	add := s.requireCases

	// alertrecipientcontrols_test.go
	add("TestOutboundRecipientBundleSources", names("valid foreign mixed-source missing-source nested"))

	// alertrecipientisolation_test.go
	add("TestOutboundRecipientSameOrganization", names("false true"))

	// authsubjectdeleteaudit_test.go
	add("TestAuthSubjectDeleteSignedDiagnosticIsolation", names("concurrent"), names("0 1 2 3 4 5 6 7"))

	// cmnrdeleteaudit_test.go
	add("TestCMNRDeleteAuditMixedFailureAtomicity", names("service_delete_audit_events user_cmnr_delete_audit_events"))
	add("TestCMNRDeleteAuditPlatformAttributionAndMixedTransaction", names("ORG_MEMBER ORG_ADMIN DEFAULT"))
	add("TestCMNRDeleteAuditRollbackFailureAndMissingSchema", names("audit all_audit schema rejected retry later_group"))
	add("TestCMNRDeleteAuditUserFirstSystemAndSuppressedDelete", names("UserFirst SystemUnknownOrg Suppressed"))
	add("TestCMNRDeleteAuditSignedHTTPB2AndHistory", pairs("ORG_MEMBER ORG_ADMIN", "private_false private_true"))

	// cmnrownership_test.go
	add("TestCMNROwnershipLegacyCompatibility", pairs("CM NR", "admin system"))

	// cmnrplatformadmin_test.go
	add("TestCMNRPlatformAdminInvalidRelationshipBatch", names("CM NR"))
	add("TestCMNRPlatformAdminCreate", pairs("tx_false tx_true", "default_target missing_assignment missing_cm missing_user multiple_target orgadmin_nonowner orgadmin_sameorg_nonowner owner platform_cross_org synthetic_admin system_without_assignment wrong_cm_user"))
	add("TestCMNRPlatformAdminGraphQL", names("invalid_target_false invalid_target_true"))
	add("TestCMNRPlatformAdminPostgresContention", pairs("CM NR create", "assignment_change relationship_change target_delete"))

	// coverageclosure_test.go
	add("TestCoverageClosureJSONEnvelopeBudget", names("1048575 1048576 1048577"))

	// d02s2b_validation_test.go
	add("TestD02S2B_B2", names("home-transfer personal-resources override-ID-current-home assignment-removal session-revocation"))
	add("TestD02S2B_B4", names("foreign-OA-denied target-B-OrgAdmin-positive foreign-PA-reorder wrong-foreign-parent-denied foreign-PA-remove"))
	add("TestD02S2B_B1", names("PF01/om/direct PF01/om/variables-alias-fragment PF01/om/controls PF01/oa/direct PF01/oa/variables-alias-fragment "+
		"PF01/oa/controls role-escalation/om role-escalation/oa PA-revocation/pam PA-revocation/paa independent-guards/om "+
		"independent-guards/oa independent-guards/paa independent-guards/pam BasicAuth-owner-self related-user "+
		"profile/oa/oa profile/oa/aowner profile/oa/b profile/om/om profile/om/aowner profile/om/b account-guards/oa "+
		"account-guards/om account-guards/pam account-guards/paa"))
	s.requireBelow("TestD02S2B_B1", "TestD02S2B_B1/account-guards/oa", names("createUser deleteUser authSubjects sessions deleteSession AuthSubject-add-delete BasicAuth-create-update "+
		"end-other-self-Sessions linkAccount"))
	s.requireBelow("TestD02S2B_B1", "TestD02S2B_B1/account-guards/om", names("createUser deleteUser authSubjects sessions deleteSession AuthSubject-add-delete BasicAuth-create-update "+
		"end-other-self-Sessions linkAccount"))
	s.requireBelow("TestD02S2B_B1", "TestD02S2B_B1/account-guards/pam", names("createUser deleteUser authSubjects sessions deleteSession AuthSubject-add-delete BasicAuth-create-update "+
		"end-other-self-Sessions linkAccount"))
	s.requireBelow("TestD02S2B_B1", "TestD02S2B_B1/account-guards/paa", names("createUser deleteUser authSubjects sessions deleteSession AuthSubject-add-delete BasicAuth-create-update "+
		"end-other-self-Sessions linkAccount"))
	add("TestD02S2B_B3", names("PF02/pam/create PF02/pam/update PF02/paa/create PF02/paa/update PF02/b/create PF02/b/update PF02/oa/create "+
		"PF02/oa/update PF02/om/create PF02/om/update foreign-NR-projection/pam/0 foreign-NR-projection/pam/1 "+
		"foreign-NR-projection/paa/0 foreign-NR-projection/paa/1 privacy-regression verify-owner-and-code"))

	// d02s2fix1_lock_test.go
	add("TestD02S2Fix1ContactMethodAssignmentLocks", names("create update"))

	// d02s2fix1_test.go
	add("TestD02S2Fix1RelatedUserProfiles", names("om oa"))
	add("TestD02S2Fix1ContactMethodTargets", names("name-only/pam name-only/paa name-only/b name-only/om name-only/oa name-only/ba pam/enableStatusUpdates:true "+
		"pam/private-raw pam/private:false pam/private:true pam/value:\"replacement@example.invalid\" "+
		"paa/enableStatusUpdates:true paa/private-raw paa/private:false paa/private:true "+
		"paa/value:\"replacement@example.invalid\" default-target invalid-destination invalid-name missing-assignment "+
		"missing-cm missing-user nested-rollback"))

	// epupdatedeleteaudit_concurrency_test.go
	add("TestEPUpdateDeleteAuditCapturedChildLocksPostgres", names("updateEscalationPolicy updateEscalationPolicyStep"))
	add("TestEPUpdateDeleteAuditWaitedActionReceiptPostgres", names("updateEscalationPolicy updateEscalationPolicyStep"))

	// epupdatedeleteaudit_test.go
	add("TestEPUpdateDeleteAuditRolesHTTP", pairs("updateEscalationPolicy updateEscalationPolicyStep", "default_pa foreign_org_admin foreign_pa member org_admin ordinary_default"))

	// escalationpolicydeleteaudit_capacity_test.go
	add("TestEscalationPolicyDeleteAuditFailureCapacity250", names("false true"))
	add("TestEscalationPolicyDeleteAuditByteBudgetAcrossRoots", names("0 1 current_weight_3332 current_weight_3333 current_weight_3334"))
	add("TestEscalationPolicyDeleteAuditCountBudgetAcrossRoots", names("10000 10001 16384 16385 9949 9950"))

	// escalationpolicydeleteaudit_concurrency_test.go
	add("TestEscalationPolicyDeleteAuditActionWaitAndIsolation", names("read_committed repeatable_read serializable"))
	add("TestEscalationPolicyDeleteAuditCapturedLocks", names("EP_delete step_insert step_update step_delete action_insert action_delete action_retarget favorite_insert "+
		"favorite_unset"))

	// escalationpolicydeleteaudit_test.go
	add("TestEscalationPolicyDeleteAuditHTTPRoles", names("org_admin foreign_pa default_pa same_org_batch member foreign_org_admin cross_org_pa missing "+
		"valid_foreign_org_admin pa_missing"))
	add("TestEscalationPolicyDeleteAuditMixedAtomicity", names("all_success without_service ep_key ep_cmnr earlier_group_failure remaining_reference in_use later_group_failure "+
		"ep_append_failure key_append_failure cmnr_append_failure"))

	// escalationpolicytransactionallog_test.go
	add("TestEscalationPolicyTransactionalLogHTTPRollback", names("invalid_step_id missing_step_id foreign_step_id"))
	add("TestEscalationPolicyTransactionalLogStore", names("commit rollback later_sql_failure nil_transaction"))
	add("TestEscalationPolicyTransactionalLogHTTPSuccess", names("platform_admin_false platform_admin_true"))

	// globalorganizationaudit_test.go
	add("TestGlobalOrganizationDefaultExistingManagement", names("pd0 pdm"))

	// globalorganizationrulesclear_test.go
	add("TestGlobalOrganizationHistoricalForeignRulesClear", names("pam paa pd0 pdm signed-HTTP-cancellation"))

	// globalorganizationschedule_test.go
	add("TestGlobalOrganizationHomeNotificationCompatibility", names("oa pam"))
	add("TestGlobalOrganizationForeignTemporarySchedule", names("pam paa pd0 pdm oa om od pam/foreign-user pam/invalid-range pam/clear-and-set-rollback pd0/foreign-user "+
		"pd0/invalid-range pd0/clear-and-set-rollback"))

	// gqlapikeys_test.go
	add("TestGQLAPIKeys", names("admin user"))

	// graphqlepmanagement_test.go
	add("TestEPB1DeleteTransactions", names("member_ep_only linked_service_fk member_ep_service admin_service_ep mixed_rotation_schedule_ep missing duplicate "+
		"over50 earlier_rotation_failure later_ep_failure missing_cm_is_noop later_foreign_cm_failure "+
		"earlier_schedule_failure mixed_home_foreign positive_cm_nr"))
	add("TestEPB1NestedAndDestinations", names("standalone_nested_ep service_parent_authorized later_nested_error later_invalid_step_rollback disabled_labels "+
		"set_label_disabled direct_nested_schedule direct_nested_rotation same_org_schedule_replace "+
		"same_org_schedule_rereplace same_org_rotation_replace foreign_schedule_rollback foreign_rotation_rollback "+
		"foreign_user_action legacy_targets remove_all_actions personal_favorite"))
	add("TestEPB1Roles", names("OrgMember OrgAdmin PlatformAdminMember PlatformAdminAdmin"))
	add("TestEPB1IndirectDeletion", names("OrgMember/rotation/referenced=false OrgMember/rotation/referenced=true OrgMember/schedule/referenced=false "+
		"OrgMember/schedule/referenced=true OrgAdmin/rotation/referenced=false OrgAdmin/rotation/referenced=true "+
		"OrgAdmin/schedule/referenced=false OrgAdmin/schedule/referenced=true PlatformAdminMember/rotation/referenced=false "+
		"PlatformAdminMember/rotation/referenced=true PlatformAdminMember/schedule/referenced=false "+
		"PlatformAdminMember/schedule/referenced=true PlatformAdminAdmin/rotation/referenced=false "+
		"PlatformAdminAdmin/rotation/referenced=true PlatformAdminAdmin/schedule/referenced=false "+
		"PlatformAdminAdmin/schedule/referenced=true"))

	// graphqlescalationpolicyactionorganization_test.go
	add("TestGraphQLEscalationPolicyActionOrganizationCompatibility", names("malformed_UUID_errors_retain_existing_fields_and_messages same-Org_User_current_user_and_channel_actions "+
		"duplicate_actions_and_action_limit_retain_existing_behavior nested_policy_schedule_and_rotation_creation"))
	add("TestGraphQLEscalationPolicyActionOrganizationCreate", names("schedule rotation source_authorization_precedes_target_validation "+
		"nested_policy_failure_rolls_back_earlier_nested_resources"))
	add("TestGraphQLEscalationPolicyActionOrganizationUpdate", names("schedule rotation foreign_source_rejects_before_malformed_target"))
	add("TestGraphQLEscalationPolicyActionOrganizationHistoricalRemoval", pairs("rotation schedule", "empty user user_and_own_target"))
	add("TestGraphQLEscalationPolicyActionOrganizationValidationPrecedence", names("schedule/later_rotation/CREATE_malformed_User_before_malformed_target "+
		"schedule/later_rotation/CREATE_duplicate_before_malformed_target "+
		"schedule/later_rotation/UPDATE_delay_before_malformed_target "+
		"schedule/later_rotation/UPDATE_new_duplicate_before_malformed_target "+
		"schedule/later_rotation/UPDATE_retained_duplicate_before_malformed_target "+
		"schedule/later_schedule/CREATE_malformed_User_before_malformed_target "+
		"schedule/later_schedule/CREATE_duplicate_before_malformed_target "+
		"schedule/later_schedule/UPDATE_delay_before_malformed_target "+
		"schedule/later_schedule/UPDATE_new_duplicate_before_malformed_target "+
		"schedule/later_schedule/UPDATE_retained_duplicate_before_malformed_target "+
		"rotation/later_rotation/CREATE_malformed_User_before_malformed_target "+
		"rotation/later_rotation/CREATE_duplicate_before_malformed_target "+
		"rotation/later_rotation/UPDATE_delay_before_malformed_target "+
		"rotation/later_rotation/UPDATE_new_duplicate_before_malformed_target "+
		"rotation/later_rotation/UPDATE_retained_duplicate_before_malformed_target "+
		"rotation/later_schedule/CREATE_malformed_User_before_malformed_target "+
		"rotation/later_schedule/CREATE_duplicate_before_malformed_target "+
		"rotation/later_schedule/UPDATE_delay_before_malformed_target "+
		"rotation/later_schedule/UPDATE_new_duplicate_before_malformed_target "+
		"rotation/later_schedule/UPDATE_retained_duplicate_before_malformed_target"))

	// graphqlescalationpolicysteporganization_test.go
	add("TestGraphQLEscalationPolicyStepParentOrganizationPolicyUpdate", names("own_reorder invalid_or_foreign_step_rolls_back_earlier_parent_and_step_changes "+
		"own_deletion_and_reorder_remain_transactional"))
	add("TestGraphQLEscalationPolicyStepParentOrganizationUpdate", names("own_delay_update_and_existing_user_action_replacement "+
		"foreign_and_missing_step_reject_before_delay_or_action_mutation "+
		"own_action_failure_rolls_back_delay_and_action_deletion own_actions_can_still_be_removed"))
	add("TestGraphQLEscalationPolicyStepValidationCompatibility", names("malformed_parent malformed_parent_with_actions omitted_parent low_delay high_delay "+
		"delay_before_foreign_parent_lookup delay_before_missing_parent_lookup parent_and_delay_validation_order "+
		"actions_delay_precedes_UUID_and_conflicts empty_actions_coded_delay actions_rotation_conflict_precedes_UUID "+
		"actions_schedule_conflict_precedes_UUID schedule_rotation_conflict_precedes_normalization "+
		"malformed_step_UUID_before_delay_or_action_mutation"))
	add("TestGraphQLEscalationPolicyStepParentOrganizationCreate", names("foreign_and_missing_parents_reject_before_any_child_persists "+
		"parent_authorization_precedes_nested_resource_validation own_parent_accepts_the_same_plain_and_nested_inputs "+
		"new_policy_and_nested_steps_share_the_transaction "+
		"nested_step_failure_rolls_back_policy_and_earlier_nested_schedule"))
	s.requireBelow("TestGraphQLEscalationPolicyStepParentOrganizationCreate", "TestGraphQLEscalationPolicyStepParentOrganizationCreate/foreign_and_missing_parents_reject_before_any_child_persists", names("plain schedule rotation actions"))
	s.requireBelow("TestGraphQLEscalationPolicyStepParentOrganizationCreate", "TestGraphQLEscalationPolicyStepParentOrganizationCreate/own_parent_accepts_the_same_plain_and_nested_inputs", names("plain schedule rotation actions"))

	// graphqlexistingrootboundaries_test.go
	add("TestExistingRootGlobalCrossOrganizationCascade", names("foreign_ep_schedule foreign_ep_rotation foreign_schedule_rotation"))
	add("TestExistingRootGlobalDeleteCompleteSet", names("OrgAdminA_EP OrgAdminA_Schedule OrgAdminA_Rotation PlatformAdminMember_EP PlatformAdminMember_Schedule "+
		"PlatformAdminMember_Rotation"))
	add("TestExistingRootGlobalRelationshipRejections", names("OrgAdminA PlatformAdminMember"))

	// graphqlexistingrootglobal_test.go
	add("TestExistingRootGlobalNestedMatrix", names("DefaultRestricted OrgAdminA OrgMemberA PlatformAdminAdmin PlatformAdminMember"))
	add("TestExistingRootGlobalRootMatrix", names("DefaultRestricted OrgAdminA OrgMemberA PlatformAdminAdmin PlatformAdminMember"))

	// graphqlexistingrootsecurity_test.go
	add("TestExistingRootGlobalParentAfterLock", names("step schedule"))
	add("TestExistingRootGlobalForeignCascade", pairs("PlatformAdminAdmin PlatformAdminMember", "rotation_rule rotation_action schedule_action"))
	add("TestExistingRootGlobalForeignRelations", names("PlatformAdminAdmin PlatformAdminMember"))
	add("TestExistingRootGlobalNaturalDeadlock", names("PlatformAdminAdmin PlatformAdminMember"))
	add("TestExistingRootGlobalNestedRootBoundary", names("PlatformAdminAdmin PlatformAdminMember"))
	add("TestExistingRootGlobalMixedGroupScopes", pairs("PlatformAdminAdmin PlatformAdminMember", "reverse=false reverse=true"))

	// graphqlintegrationkeyauthorization_test.go
	add("TestGraphQLIntegrationKeyAuthorizationPlatformAdmin", names("ORG_MEMBER ORG_ADMIN"))

	// graphqlintegrationkeydelete_test.go
	add("TestGraphQLIntegrationKeyDeleteMember", names("generic-a generic-b missing extra-a extra-b"))
	add("TestGraphQLIntegrationKeyDeletePlatformAdmin", names("ORG_MEMBER ORG_ADMIN"))

	// graphqloncall_test.go
	add("TestGraphQLOnCall", names("User_EP_Direct User_EP_Rotation_Direct User_EP_Schedule_Add_Override User_EP_Schedule_Add_Override#01 "+
		"User_EP_Schedule_Add_Override#02 User_EP_Schedule_Add_Override#03 User_EP_Schedule_Add_Override#04 "+
		"User_EP_Schedule_Add_Override#05 User_EP_Schedule_Add_Override#06"))

	// graphqloncallassignments_test.go
	add("TestGraphQLOnCallAssignments", names("User_EP_Direct User_EP_Rotation_Direct Only_One_User_EP_Rotation_Direct Multiple_Users_EP_Rotation_Direct "+
		"User_EP_Schedule_Add_an_Active_Override User_EP_Schedule_Inactive_Add_Override User_EP_Schedule_Replace_Override "+
		"User_EP_Schedule_Inactive_Replace_Override User_EP_Schedule_Replace_Override_Absent "+
		"User_EP_Schedule_No_Days_Replace_Override_Absent User_EP_Schedule_Replace_Rotation_Override "+
		"User_EP_Schedule_Replace_Rotation_Override_(Inactive) User_EP_Schedule_Replace_Rotation_Override_No_Service "+
		"User_EP_Schedule_Replace_Rotation_Override_Double_Service User_EP_Schedule_Replace_Rotation_Override_Absent "+
		"User_EP_Schedule_Remove_Rotation_Override User_EP_Schedule_Remove_Override User_EP_Schedule_Multiple_Overrides"))

	// graphqlrootorganizationscopedcrud_test.go
	add("TestGraphQLRootOrganizationScopedHumanCRUD", names("direct_batch_and_alternate_materialization search_pagination_only_omit_and_favorites "+
		"update_scopes_lock_and_final_write delete_is_scoped_and_mixed_batches_are_atomic "+
		"GraphQL-local_schedule_and_rotation_destination_adapter retired_GQL_API_key_cannot_read_roots"))
	s.requireBelow("TestGraphQLRootOrganizationScopedHumanCRUD", "TestGraphQLRootOrganizationScopedHumanCRUD/search_pagination_only_omit_and_favorites", names("service schedule rotation policy"))
	s.requireBelow("TestGraphQLRootOrganizationScopedHumanCRUD", "TestGraphQLRootOrganizationScopedHumanCRUD/update_scopes_lock_and_final_write", names("service schedule rotation policy"))
	s.requireBelow("TestGraphQLRootOrganizationScopedHumanCRUD", "TestGraphQLRootOrganizationScopedHumanCRUD/delete_is_scoped_and_mixed_batches_are_atomic", names("service schedule rotation policy"))
	s.requireBelow("TestGraphQLRootOrganizationScopedHumanCRUD", "TestGraphQLRootOrganizationScopedHumanCRUD/GraphQL-local_schedule_and_rotation_destination_adapter", names("schedule_field_value schedule_display_info rotation_field_value rotation_display_info"))

	// graphqlrotationruledelete_test.go
	add("TestRotationRuleDeleteConcurrentReparent", names("schedule-id rotation-away rotation-into schedule-organization rule-deleted"))
	add("TestRotationRuleDeleteCompleteSet", names("multiple duplicate missing valid-missing mixed integration-key foreign-mixed late-missing-policy "+
		"late-foreign-policy late-missing-key limit-50 limit-51 invalid-uuid"))
	add("TestRotationRuleDeleteRoles", pairs("Default DefaultPA OrgAdmin OrgMember PAHomeAdmin PAHomeMember", "foreign=true foreign=false"))

	// graphqlschedulerotationorganization_test.go
	add("TestGraphQLScheduleRotationSameOrganization", names("same_organization_create_and_update foreign_and_missing_rotations_reject_without_changing_existing_rules "+
		"schedule_authorization_precedes_target_validation_and_resolution existing_target_type_and_UUID_validation "+
		"user_targets_require_affiliation_and_retain_current_user_compatibility "+
		"retired_API_key_and_human_removal_of_an_unavailable_historical_relationship "+
		"empty_rules_remove_own_target_and_allow_unavailable_targets"))

	// graphqlservicedelete_test.go
	add("TestGraphQLServiceDeleteF1CascadeBoundary", names("schedule rotation"))
	add("TestGraphQLServiceDeleteF1CompleteSet", names("home_foreign foreign_missing missing invalid wrong_type nil"))
	add("TestGraphQLServiceDeleteF1MixedIsolation", names("home_key foreign_key missing_key home_unused_EP foreign_EP home_EP_FK home_schedule foreign_schedule home_rotation "+
		"foreign_rotation"))

	// graphqlservicemanagement_test.go
	add("TestGraphQLServiceManagementCascade", names("Member OrgAdmin PlatformAdmin"))
	add("TestGraphQLServiceManagementDeleteTransactions", names("foreign_batch missing_batch earlier_roots_later_service earlier_key_later_service earlier_rotation_failure "+
		"earlier_schedule_failure earlier_key_failure later_policy_FK_failure"))
	add("TestGraphQLServiceManagementMemberNestedAndFields", names("plain policy favorite heartbeat traditional_key mixed"))
	add("TestGraphQLServiceManagementRoles", names("OrgMember OrgAdmin PlatformAdminMember PlatformAdminAdmin"))
	add("TestGraphQLServiceManagementUpdateValidationAndTrigger", names("foreign_EP missing_EP missing_Service invalid_Service invalid_name"))
	add("TestServiceManagementInternalAndHTTPIdentity", names("missing legacy_User legacy_Admin mismatched_Requester Machine"))

	// graphqlserviceplatformadmin_test.go
	add("TestGraphQLServicePlatformAdminForeignUpdate", names("ORG_MEMBER ORG_ADMIN"))

	// graphqlservicepolicyorganization_test.go
	add("TestGraphQLServicePolicySameOrganization", names("create_foreign_and_missing_policies_are_unavailable_without_side_effects "+
		"create_existing_same_organization_policy_and_children "+
		"create_nested_policy_in_the_same_transaction_and_organization "+
		"update_foreign_and_missing_policies_preserve_the_original_service update_same_organization_replacement_policy "+
		"service_validation_precedes_existing_policy_resolution child_failure_rolls_back_existing_policy "+
		"child_failure_rolls_back_nested_policy"))

	// graphqluseroncallstepsorganization_test.go
	add("TestGraphQLUserOnCallStepsAPIKeyCompatibility", names("user-a user-b foreign-only"))
	add("TestGraphQLUserOnCallStepsMissingOrganization", names("missing default"))
	add("TestGraphQLUserOnCallStepsOrganizationScoped", names("self_mixed same_organization_mixed visible_foreign_user_mixed foreign_only own_only no_assignments ended "+
		"future_null_end admin_self_mixed admin_foreign_user admin_foreign_only reciprocal_self reciprocal_foreign_user "+
		"reciprocal_foreign_only bad_user nonexistent_user"))
	add("TestUserOnCallStepsResolverAuthority", names("valid_authority/bad valid_authority/none valid_authority/nonexistent valid_authority/own-only "+
		"valid_authority/user-b inconsistent_authority_actor inconsistent_authority_source inconsistent_session "+
		"inconsistent_source inconsistent_user missing_authority missing_requester zero_authority"))
	add("TestUserOnCallStepsStoreOrganizationCompatibility", names("nil/tx=false nil/tx=true A/tx=false A/tx=true B/tx=false B/tx=true permission_denied_scoped=false "+
		"permission_denied_scoped=true transaction_visibility"))
	s.requireBelow("TestUserOnCallStepsStoreOrganizationCompatibility", "TestUserOnCallStepsStoreOrganizationCompatibility/nil/tx=false", names("user-a foreign-only own-only none ended future nonexistent bad"))
	s.requireBelow("TestUserOnCallStepsStoreOrganizationCompatibility", "TestUserOnCallStepsStoreOrganizationCompatibility/nil/tx=true", names("user-a foreign-only own-only none ended future nonexistent bad"))
	s.requireBelow("TestUserOnCallStepsStoreOrganizationCompatibility", "TestUserOnCallStepsStoreOrganizationCompatibility/A/tx=false", names("user-a foreign-only own-only none ended future nonexistent bad"))
	s.requireBelow("TestUserOnCallStepsStoreOrganizationCompatibility", "TestUserOnCallStepsStoreOrganizationCompatibility/A/tx=true", names("user-a foreign-only own-only none ended future nonexistent bad"))
	s.requireBelow("TestUserOnCallStepsStoreOrganizationCompatibility", "TestUserOnCallStepsStoreOrganizationCompatibility/B/tx=false", names("user-a foreign-only own-only none ended future nonexistent bad"))
	s.requireBelow("TestUserOnCallStepsStoreOrganizationCompatibility", "TestUserOnCallStepsStoreOrganizationCompatibility/B/tx=true", names("user-a foreign-only own-only none ended future nonexistent bad"))
	s.requireBelow("TestUserOnCallStepsStoreOrganizationCompatibility", "TestUserOnCallStepsStoreOrganizationCompatibility/transaction_visibility", pairs("nil A B", "tx=false tx=true"))

	// graphqluseroverrideorganization_test.go
	add("TestUserOverrideOrganizationNonLockingParent", names("read update delete search create"))

	// graphqluseroverridevalidation_test.go
	add("TestGraphQLUserOverrideCreateValidationPrecedence", names("equal-existing-users equal-casefold-users equal-missing-users equal-casefold-missing-users missing-add-only "+
		"missing-remove-only missing-add-with-existing-remove missing-remove-with-existing-add "+
		"distinct-missing-users-add-first malformed-add malformed-remove invalid-range-before-equal-users "+
		"expired-before-equal-users no-users"), names("own-schedule foreign-schedule missing-schedule"))

	// multiackorganization_test.go
	add("TestMultiAckOrganizationGraphQLRoundTripAndDenial", names("user-a_own_policy user-a_foreign_UUID_denial user-other_own_policy user-other_foreign_UUID_denial "+
		"00000000-0000-0000-0000-000000000002_own_policy 00000000-0000-0000-0000-000000000002_foreign_UUID_denial"))

	// multiackvalidation_test.go
	add("TestMultiAckValidationRuntimeMatrix", names("omitted_existing_step_upgrades_to_false explicit_false explicit_true false_cycle_survives_step_edit_to_true "+
		"true_cycle_survives_step_edit_to_false"))
	add("TestMultiAckValidationCloseCancelsDelayedRules", names("false true"))

	// productaudit_create_identity_test.go
	add("TestProductAuditCreateFailureIdentity", names("NotificationRule BasicAuth AuthSubject"))

	// productaudit_fix1_test.go
	add("TestProductAuditCreateFavorites", names("service policy schedule rotation user"))

	// productaudit_parent_create_test.go
	add("TestProductAuditParentCreateAttribution", names("A14 A25"))
	s.requireBelow("TestProductAuditParentCreateAttribution", "TestProductAuditParentCreateAttribution/A14", names("AuditAppend AuthorizationPrivacy BusinessInsert Success"))
	s.requireBelow("TestProductAuditParentCreateAttribution", "TestProductAuditParentCreateAttribution/A25", names("AuditAppend AuthorizationPrivacy BusinessInsert Success NestedDefaultPA ParticipantValidation"))

	// rotationupdateaudit_cancellation_test.go
	add("TestRotationUpdateAuditCancellationReleaseBarrier", names("cancel_after_write_pool1 cancel_staged_pool1 cancel_staged_pool4"))

	// rotationupdateaudit_fault_test.go
	add("TestRotationUpdateAuditSimulatedCommitAcknowledgements", names("commit_then_error rollback_then_error begin_failed rollback_unconfirmed completion_unknown"))

	// rotationupdateaudit_postcommit_test.go
	add("TestRotationUpdateAuditAcknowledgedCommitCleanup", names("fast_close_control slow_close_after_ack"))

	// scheduledataconcurrency_test.go
	add("TestScheduleDataConcurrency", names("foreign-child-locked/clear foreign-child-locked/rules foreign-child-locked/set foreign-child-locked/set-clear "+
		"cleanup-manager delete-after-authorization-before-child-access existing-mutation-vs-delete existing-row-writers "+
		"outer-child-root-delete-other-child-cycle root-update rules-then-temporary schedule-manager "+
		"simultaneous-first-write temporary-then-rules unrelated-root-lock"))
	add("TestScheduleDataNilScopeNoParentQuery", names("clear rules set set-clear"))

	// scheduledataglobalauthority_test.go
	add("TestScheduleDataGlobalValidationPrecedence", names("own/set/missing-user own/set/missing-user-before-later-bad-uuid own/set-clear/missing-user "+
		"own/set-clear/missing-user-before-later-bad-uuid foreign/set/missing-user "+
		"foreign/set/missing-user-before-later-bad-uuid foreign/set-clear/missing-user "+
		"foreign/set-clear/missing-user-before-later-bad-uuid missing/set/missing-user "+
		"missing/set/missing-user-before-later-bad-uuid missing/set-clear/missing-user "+
		"missing/set-clear/missing-user-before-later-bad-uuid own/rules/rule-limit own/rules/never-days "+
		"own/rules/days-without-time own/rules/time-without-days own/rules/duplicate-channel "+
		"own/rules/duplicate-channel-time own/rules/negative-id own/rules/large-id own/rules/wrong-schedule-id "+
		"own/rules/duplicate-id foreign/rules/rule-limit foreign/rules/never-days foreign/rules/days-without-time "+
		"foreign/rules/time-without-days foreign/rules/duplicate-channel foreign/rules/duplicate-channel-time "+
		"foreign/rules/negative-id foreign/rules/large-id foreign/rules/wrong-schedule-id foreign/rules/duplicate-id "+
		"missing/rules/rule-limit missing/rules/never-days missing/rules/days-without-time missing/rules/time-without-days "+
		"missing/rules/duplicate-channel missing/rules/duplicate-channel-time missing/rules/negative-id "+
		"missing/rules/large-id missing/rules/wrong-schedule-id missing/rules/duplicate-id"))
	add("TestScheduleDataNotificationValidationCombinations", pairs("own foreign missing", "count-before-weekday weekday-before-duplicate earlier-duplicate-before-later-weekday later-negative-id later-large-id mismatched-id-before-duplicate-id duplicate-id-before-later-mismatch late-destination-before-rule-fields late-invalid-destination-before-count omitted-with-invalid-supplied-id omitted-with-supplied-valid count-50-mixed-valid index-50-baseline-panic"))
	add("TestScheduleDataTemporaryValidationCombinations", names("own/set/malformed-before-missing own/set/valid-missing-malformed own/set/shift-limit-151-with-missing "+
		"own/set/shift-limit-150-with-missing own/set/shift-limit-150-valid own/set/parent-and-shift-range "+
		"own/set/parent-range-and-missing own/set/empty-shifts-parent-range own/set-clear/malformed-before-missing "+
		"own/set-clear/valid-missing-malformed own/set-clear/shift-limit-151-with-missing "+
		"own/set-clear/shift-limit-150-with-missing own/set-clear/shift-limit-150-valid "+
		"own/set-clear/parent-and-shift-range own/set-clear/parent-range-and-missing "+
		"own/set-clear/empty-shifts-parent-range own/set-clear/clear-range-after-missing "+
		"own/set-clear/clear-range-after-valid foreign/set/malformed-before-missing foreign/set/valid-missing-malformed "+
		"foreign/set/shift-limit-151-with-missing foreign/set/shift-limit-150-with-missing "+
		"foreign/set/shift-limit-150-valid foreign/set/parent-and-shift-range foreign/set/parent-range-and-missing "+
		"foreign/set/empty-shifts-parent-range foreign/set-clear/malformed-before-missing "+
		"foreign/set-clear/valid-missing-malformed foreign/set-clear/shift-limit-151-with-missing "+
		"foreign/set-clear/shift-limit-150-with-missing foreign/set-clear/shift-limit-150-valid "+
		"foreign/set-clear/parent-and-shift-range foreign/set-clear/parent-range-and-missing "+
		"foreign/set-clear/empty-shifts-parent-range foreign/set-clear/clear-range-after-missing "+
		"foreign/set-clear/clear-range-after-valid missing/set/malformed-before-missing missing/set/valid-missing-malformed "+
		"missing/set/shift-limit-151-with-missing missing/set/shift-limit-150-with-missing "+
		"missing/set/shift-limit-150-valid missing/set/parent-and-shift-range missing/set/parent-range-and-missing "+
		"missing/set/empty-shifts-parent-range missing/set-clear/malformed-before-missing "+
		"missing/set-clear/valid-missing-malformed missing/set-clear/shift-limit-151-with-missing "+
		"missing/set-clear/shift-limit-150-with-missing missing/set-clear/shift-limit-150-valid "+
		"missing/set-clear/parent-and-shift-range missing/set-clear/parent-range-and-missing "+
		"missing/set-clear/empty-shifts-parent-range missing/set-clear/clear-range-after-missing "+
		"missing/set-clear/clear-range-after-valid"))

	// scheduledataorganization_test.go
	add("TestScheduleDataOrganizationDestinationRollback", pairs("own foreign missing", "insert update"))
	add("TestScheduleDataOrganizationGraphQL", names("API-key/clear API-key/rules API-key/set API-key/set-clear user/clear/own user/clear/foreign user/clear/missing "+
		"user/rules/own user/rules/foreign user/rules/missing user/set/own user/set/foreign user/set/missing "+
		"user/set-clear/own user/set-clear/foreign user/set-clear/missing admin/clear/own admin/clear/foreign "+
		"admin/clear/missing admin/rules/own admin/rules/foreign admin/rules/missing admin/set/own admin/set/foreign "+
		"admin/set/missing admin/set-clear/own admin/set-clear/foreign admin/set-clear/missing"))
	add("TestScheduleDataOrganizationInvalidHuman", names("missing-requester/clear missing-requester/rules missing-requester/set missing-requester/set-clear "+
		"missing-authority/clear missing-authority/rules missing-authority/set missing-authority/set-clear "+
		"zero-authority/clear zero-authority/rules zero-authority/set zero-authority/set-clear inconsistent-session/clear "+
		"inconsistent-session/rules inconsistent-session/set inconsistent-session/set-clear inconsistent-source/clear "+
		"inconsistent-source/rules inconsistent-source/set inconsistent-source/set-clear inconsistent-actor/clear "+
		"inconsistent-actor/rules inconsistent-actor/set inconsistent-actor/set-clear inconsistent-authority-actor/clear "+
		"inconsistent-authority-actor/rules inconsistent-authority-actor/set inconsistent-authority-actor/set-clear "+
		"Default/clear Default/rules Default/set Default/set-clear missing-assignment/clear missing-assignment/rules "+
		"missing-assignment/set missing-assignment/set-clear zero-organization-assignment"))
	add("TestScheduleDataOrganizationStore", names("clear/own-existing clear/own-first-write clear/foreign-existing clear/foreign-absent clear/foreign-malformed "+
		"clear/missing clear/wrapper clear/nil-scope clear/zero-scope rules/own-existing rules/own-first-write "+
		"rules/foreign-existing rules/foreign-absent rules/foreign-malformed rules/missing rules/wrapper rules/nil-scope "+
		"rules/zero-scope set/own-existing set/own-first-write set/foreign-existing set/foreign-absent "+
		"set/foreign-malformed set/missing set/wrapper set/nil-scope set/zero-scope set-clear/own-existing "+
		"set-clear/own-first-write set-clear/foreign-existing set-clear/foreign-absent set-clear/foreign-malformed "+
		"set-clear/missing set-clear/wrapper set-clear/nil-scope set-clear/zero-scope set/foreign-user-affiliation "+
		"set-clear/foreign-user-affiliation"))

	// scheduledatavalidation_test.go
	add("TestScheduleDataJSONAndTemporaryCompatibility", names("temporary-preserves-rules rules-preserve-temporary split-and-merge past-start-clipping"))
	add("TestScheduleDataGraphQLValidationPrecedence", names("malformed-schedule/clear malformed-schedule/rules malformed-schedule/set malformed-schedule/set-clear "+
		"clear-start-only/own clear-start-only/foreign clear-start-only/missing clear-end-only/own clear-end-only/foreign "+
		"clear-end-only/missing unknown-dest/own unknown-dest/foreign unknown-dest/missing unsupported-dest/own "+
		"unsupported-dest/foreign unsupported-dest/missing invalid-dest/own invalid-dest/foreign invalid-dest/missing "+
		"combined-dest-before-rule-count/own combined-dest-before-rule-count/foreign "+
		"combined-dest-before-rule-count/missing"))
	add("TestScheduleDataNotificationValidationPrecedence", names("rule-limit/own rule-limit/foreign rule-limit/missing never-days/own never-days/foreign never-days/missing "+
		"days-without-time/own days-without-time/foreign days-without-time/missing time-without-days/own "+
		"time-without-days/foreign time-without-days/missing duplicate-on-change/own duplicate-on-change/foreign "+
		"duplicate-on-change/missing duplicate-time/own duplicate-time/foreign duplicate-time/missing negative-id/own "+
		"negative-id/foreign negative-id/missing large-id/own large-id/foreign large-id/missing wrong-schedule-id/own "+
		"wrong-schedule-id/foreign wrong-schedule-id/missing duplicate-id/own duplicate-id/foreign duplicate-id/missing "+
		"index-50-baseline-panic/own index-50-baseline-panic/foreign index-50-baseline-panic/missing "+
		"count-50-omitted-and-supplied-id-allocation"))
	add("TestScheduleDataTemporaryValidationPrecedence", names("invalid-range/set/own invalid-range/set/foreign invalid-range/set/missing invalid-range/set-clear/own "+
		"invalid-range/set-clear/foreign invalid-range/set-clear/missing future-end/set/own future-end/set/foreign "+
		"future-end/set/missing future-end/set-clear/own future-end/set-clear/foreign future-end/set-clear/missing "+
		"shift-limit/set/own shift-limit/set/foreign shift-limit/set/missing shift-limit/set-clear/own "+
		"shift-limit/set-clear/foreign shift-limit/set-clear/missing malformed-user/set/own malformed-user/set/foreign "+
		"malformed-user/set/missing malformed-user/set-clear/own malformed-user/set-clear/foreign "+
		"malformed-user/set-clear/missing missing-user/set/own missing-user/set/foreign missing-user/set/missing "+
		"missing-user/set-clear/own missing-user/set-clear/foreign missing-user/set-clear/missing shift-range/set/own "+
		"shift-range/set/foreign shift-range/set/missing shift-range/set-clear/own shift-range/set-clear/foreign "+
		"shift-range/set-clear/missing shift-containment/set/own shift-containment/set/foreign "+
		"shift-containment/set/missing shift-containment/set-clear/own shift-containment/set-clear/foreign "+
		"shift-containment/set-clear/missing combined/set/own combined/set/foreign combined/set/missing "+
		"combined/set-clear/own combined/set-clear/foreign combined/set-clear/missing clear-range/own clear-range/foreign "+
		"clear-range/missing clear-future/own clear-future/foreign clear-future/missing set-clear-range/own "+
		"set-clear-range/foreign set-clear-range/missing"))

	// schedulerotationdeleteaudit_concurrency_test.go
	add("TestSRDeleteAuditLockWaitSnapshots", names("action_retarget step_reparent_rejected rule_reparent json_update favorite_owner favorite_assignment history_update "+
		"rotation_table_order root_organization"))

	// schedulerotationdeleteaudit_roles_test.go
	add("TestSRDeleteAuditHTTPRoles", names("rotation schedule"), names("org_admin foreign_pa default_pa same_org_batch member foreign_org_admin cross_org_pa missing "+
		"valid_foreign_org_admin pa_missing"))
	add("TestSRDeleteAuditRawLimitsAndSystem", names("rotation schedule"))

	// schedulerotationdeleteaudit_test.go
	add("TestSRDeleteAuditControlledCommit", pairs("rotation schedule", "begin_failed commit_then_error completion_unknown rollback_then_error"))

	// scheduletargetupdateaudit_concurrency_test.go
	add("TestScheduleTargetUpdateNativeCapturedLocks", names("insert target_only schedule_move delete_many schedule_root_delete user_root_delete rotation_root_delete"))
	add("TestScheduleTargetUpdateNativeWaitedRuleWriters", names("retarget_into retarget_out move_schedule_out delete_many"))

	// scheduletargetupdateaudit_fault_test.go
	add("TestScheduleTargetUpdateNativeReleaseBarrier", names("audit_failure=false audit_failure=true"))

	// scheduletargetupdateaudit_test.go
	add("TestScheduleTargetUpdateBusinessTargetScope", names("user rotation"))
	add("TestScheduleTargetUpdateBusinessHTTPRoles", names("default_pa foreign_org_admin foreign_pa member org_admin ordinary_default"))
	add("TestScheduleTargetUpdateNativeHTTPRoles", names("default_pa foreign_org_admin foreign_pa member org_admin"))
	add("TestScheduleTargetUpdateNativeRuleMatrix", pairs("rotation user", "add_only clear created_at_tie_id_order delete_multiple delete_one_input_ids_ignored nil_empty_noop nil_existing_legacy_clear same same_count_time_changed"))

	// scheduleupdateaudit_cancellation_test.go
	add("TestScheduleUpdateAuditCancellationReleaseBarrier", names("cancel_after_write_pool1 cancel_staged_pool1 cancel_staged_pool4"))

	// scheduleupdateaudit_fault_test.go
	add("TestScheduleUpdateAuditSimulatedCommitAcknowledgements", names("commit_then_error rollback_then_error begin_failed rollback_unconfirmed completion_unknown"))

	// scheduleupdateaudit_postcommit_test.go
	add("TestScheduleUpdateAuditAcknowledgedCommitCleanup", names("fast_close_control slow_close_after_ack"))

	// servicecascade_capacity_test.go
	add("TestServiceCascadePG03RawInputLimitsBeforeDeduplication", names("50 51"))
	add("TestServiceCascadePG13JSONBByteBudgetAcrossRoots", names("0 1 current_weight_3331 current_weight_3332 current_weight_3333"))
	add("TestServiceCascadePG13BudgetAcrossRoots", names("16384 16385 9996 9997 9998 9999"))

	// servicecascade_test.go
	add("TestServiceCascadePG01PG02PG10ExactEffects", names("cascade explicit_after explicit_before"))
	add("TestServiceCascadePG08SuppressionAndPG21NoActualRoot", names("root child reparent partial"))
	add("TestServiceCascadePG20Isolation", names("read_committed repeatable_read serializable"))
	add("TestServiceCascadePG06ChildLockWaitRechecksMembership", pairs("alert integration_key service_favorite", "delete move"))
	add("TestServiceCascadePG13CountBudget", names("10000 16384 16385 4096 9999"))

	// servicedeleteaudit_test.go
	add("TestServiceDeleteAuditRealPostgresFailuresAndRetry", names("audit_committed_only audit_all denied_audit_all commit_rejected retry_then_success retry_exhausted"))
	add("TestServiceDeleteAuditSignedHTTPRoles", names("OrgAdminHome OrgAdminForeign OrgMember NormalPA DefaultPA OrdinaryDefault MissingAuthority"))
	add("TestServiceDeleteAuditSignedHTTPTargetsAndMixedAtomicity", names("sameOrgMulti duplicate crossOrg missing existingAndMissing mixed mixedReversed lateGroupFailure "+
		"mixedReferencedHomeEP earlyGroupRollback independentGroupScopes badRelationship"))

	// serviceupdateaudit_cancellation_test.go
	add("TestServiceUpdateAuditCancellationReleaseBarrier", names("cancel_after_write_pool1 cancel_staged_pool1 cancel_staged_pool4"))

	// serviceupdateaudit_fault_test.go
	add("TestServiceUpdateAuditSimulatedCommitAcknowledgements", names("commit_then_error rollback_then_error begin_failed rollback_unconfirmed completion_unknown"))

	// serviceupdateaudit_postcommit_test.go
	add("TestServiceUpdateAuditAcknowledgedCommitCleanup", names("fast_close_control slow_close_after_ack"))

	// serviceupdateaudit_test.go
	add("TestServiceUpdateAuditAdmissionPersistenceFailure", names("request_id authority_lookup_error persistence_failure"))
	add("TestServiceUpdateAuditAuthorityTransitions", names("RoleDemotion RolePromotion NormalToNormal NormalToDefault DefaultToNormal PlatformAdminRemoval PlatformAdminGrant"))
	add("TestServiceUpdateAuditPreResolverScope", names("non_human resolver_denial default_authority"))
	s.requireBelow("TestServiceUpdateAuditPreResolverScope", "TestServiceUpdateAuditPreResolverScope/default_authority", names("other_mutation_alias update_aliases platform_admin"))

	// signedhumanread_test.go
	add("TestSignedHumanReadOrganization", names("search_privacy"), names("pa-a pa-default"), names("channel_name channel_type contact_method_type raw_email raw_phone raw_webhook service_name user_name"))

	// staffingcycleintegrity_test.go
	add("TestStaffingInvalidAssignments", names("absent default multiple unknown-role foreign-admin"))
	add("TestStaffingDelayedAndAckClose", names("false true"))

	// supportedmultiack_test.go
	add("TestSupportedMultiAckLifecycle", names("false"))

	// systemlimits_test.go
	add("TestSystemLimits", names("calendar_subscriptions_per_user contact_methods_per_user ep_actions_per_step ep_steps_per_policy "+
		"heartbeat_monitors_per_service integration_keys_per_service notification_rules_per_user participants_per_rotation "+
		"rules_per_schedule targets_per_schedule unacked_alerts_per_service unacked_alerts_per_service#01 "+
		"user_overrides_per_schedule"))

	// traditional_integration_key_ingress_test.go
	add("TestTraditionalIntegrationKeyProviderIngress", names("grafana prometheusAlertmanager site24x7"))

	// twilioorganizationfixture_test.go
	add("TestC9RepairBuiltInPrivateDelivery", names("SMS EMAIL"))

	// twiliosmsreplylast_test.go
	add("TestTwilioSMSReplyLast", names("legacy-verbs legacy-codes retired-service-codes incomplete-or-malformed unknown-reference"))

	// twiliosmsurl_test.go
	add("TestTwilioURL_SMS", names("default_URL_in_sms_body General.ShortURL_in_sms_body General.DisableSMSLinks_with_General.ShortURL_set "+
		"General.DisableSMSLinks_using_default_URL"))

	// user_destination_authority_test.go
	add("TestUserDestinationAuthority", names("canonical-users-and-independent-validation default-platform-foreign default-platform-key-foreign member-home "+
		"member-isolated normal-platform-foreign org-admin-home org-admin-isolated personal-key-home personal-key-isolated"))

	// userdeleteaudit_capacity_test.go
	add("TestUserDeleteAuditCapacity", names("0 256 257 1024 2048 4095 4096 4097 5000 20000"))
	add("TestUserDeleteAuditRotationIdentity", names("UVW UUVW UVUW UUU U1U2 missing_state large"))

	// userdeleteaudit_concurrency_test.go
	add("TestUserDeleteAuditRealTwoSecondWriter", pairs("commit rollback writer_first", "0 1 2"))

	// userdeleteaudit_effects_test.go
	add("TestUserDeleteAuditCompleteB2", names("legacy_referenced_user_is_preserved legal_owned_b2"))

	// userdeleteaudit_fault_test.go
	add("TestUserDeleteAuditCommitUnknownOverPostgres", names("commit_then_error rollback_then_error completion_unknown"))
	add("TestUserDeleteAuditPageAndTempFaults", names("temp_write_error temp_suppressed_insert missing_page duplicate_page page_rows_error wrong_returning wrong_manifest"))
	add("TestUserDeleteAuditRotationStateFaults", names("suppressed_state_update wrong_state_binding"))

	// userdeleteaudit_heap_test.go
	add("TestUserDeleteAuditHundredUsersAndHeap", names("original_100_roots_25700_history_preserved independent_legal_10_roots"))

	// userdeleteaudit_http_test.go
	add("TestUserDeleteAuditHTTPMixedAndPrivacy", names("mixed double_user duplicate_missing foreign_default_cm cm_count nr_count append_failure"))
	add("TestUserDeleteAuditHTTPOrganizations", names("normal/home normal/foreign normal/default normal/unknown normal/missing default/home default/foreign "+
		"default/default default/unknown default/missing default/self"))

	// userdeleteaudit_retarget_test.go
	add("TestUserDeleteAuditFreshOrganizationAndRetarget", names("organization_and_retarget metadata_only"))

	// userdeleteaudit_rotation_trace_test.go
	add("TestUserDeleteAuditRotationTrace", names("UVW/active_0 UVW/active_1 UVW/active_2 UUVW/active_0 UUVW/active_1 UUVW/active_2 UUVW/active_3 UVUW/active_0 "+
		"UVUW/active_1 UVUW/active_2 UVUW/active_3 UUU/active_0 UUU/active_1 UUU/active_2"))

	// userdeleteaudit_serialization_test.go
	add("TestUserDeleteAuditCoveredSerialization", names("user_user user_user_reverse user_cmnr cmnr_user user_override override_user"))
	add("TestUserDeleteAuditExternalRotationWriter", names("participant state"))

	// userdeleteaudit_test.go
	add("TestUserDeleteAuditHTTPFoundation", names("pure_unknown normal duplicate_missing member_denied orgadmin_denied cm nr cmnr late_uuid late_count self"))

	// userfavoriteisolation_test.go
	add("TestUserFavoriteUnsetConcurrentIsolation", names("TargetTypeEscalationPolicy TargetTypeRotation TargetTypeSchedule TargetTypeService TargetTypeUser"))
	add("TestUserFavoriteUnsetIsolation", names("cross-organization same-organization"), names("TargetTypeEscalationPolicy TargetTypeRotation TargetTypeSchedule TargetTypeService TargetTypeUser"))

	// useroverridedeleteaudit_concurrency_test.go
	add("TestUODeleteAuditLockWaitSnapshots", names("update reparent parent_org delete schedule_delete_first"))
	add("TestUODeleteAuditScheduleWaitsAndLateWrites", names("schedule_delete override_update late_insert referenced_user_delete"))

	// useroverridedeleteaudit_test.go
	add("TestUODeleteAuditControlledCommit", names("commit_then_error rollback_then_error completion_unknown begin_failed"))
	add("TestUODeleteAuditRollback", names("receipt_suppressed receipt_changed append late_service deferred_commit"))
	add("TestUODeleteAuditMixedUser", names("platform_admin=false platform_admin=true"))
}
