//go:build unix

package main

import "strings"

// Each dimension represents one actual t.Run. An individual label may
// itself contain slashes. Keep the finite business inputs independent of
// observed events so a missing loop cannot silently change the contract.
func (s *suiteSpec) requireCases(top string, dimensions ...[]string) {
	if _, exists := s.tests[top]; exists {
		panic("duplicate scenario manifest for " + top)
	}
	s.requireBelow(top, top, dimensions...)
}

func (s *suiteSpec) requireBelow(top, root string, dimensions ...[]string) {
	if root != top && s.parents[root] == "" {
		panic("unregistered scenario parent")
	}
	parents := []string{root}
	for _, labels := range dimensions {
		var next []string
		for _, parent := range parents {
			for _, label := range labels {
				name := parent + "/" + label
				if label == "" || s.parents[name] != "" {
					panic("invalid scenario for " + top)
				}
				s.parents[name] = parent
				s.tests[top] = append(s.tests[top], name[len(top)+1:])
				next = append(next, name)
			}
		}
		parents = next
	}
}

// Pairs passed to a single t.Run with a literal slash in the name.
func pairs(left, right string) []string {
	var labels []string
	for _, a := range strings.Fields(left) {
		for _, b := range strings.Fields(right) {
			labels = append(labels, a+"/"+b)
		}
	}
	return labels
}

func (s *suiteSpec) requireSmokeCases() {
	names := strings.Fields
	add := s.requireCases
	add("TestHumanAuthoritySignedHTTPAdmission", names("oa od odm om pam pd0 pdm"), names("assignment-contradictory assignment-missing authority-read-error"))
	add("TestHumanAuthorityValidNormalSelfService", names("oa om pam"))
	add("TestAuthSubjectDeleteRealAttributionInterleaving", names("missing_assignment_insert update_after update_before"))
	add("TestAuthSubjectDeleteRealSerialization", names("a_a a_cm a_rollback_a a_user cm_a cm_rollback_a cross_owner_cm_a user_a user_rollback_a"))
	add("TestAuthSubjectDeleteRealTimeoutAndDeadlock", names("deadlock lock_timeout"))
	add("TestAuthSubjectDeleteSignedHTTP", names("oa_b oa_oa od_b om_b om_om paa_b pam_aowner pam_b pam_pd0 pd0_b pd0_missing pd0_pd0"))
	add("TestAuthSubjectDeleteSignedMixedErrorDiagnostics", names("sensitive_first sibling_first wrapped_sql"))
	add("TestAuthSubjectDeleteSignedMixedFields", names("a_cm a_user cm_a user_a"))
	add("TestAuthSubjectDeleteSignedPrivacyAndAtomicFailure", names("audit capture delete reinsert suppress"))
	add("TestNativeAuthorizationCMNR", pairs("A45 A46", "default_pa home_batch normal_pa normal_pa_two_foreign"))
	add("TestNativeAuthorizationCMNRRollback", names("contactMethod notificationRule"))
	add("TestNativeAuthorizationForeignAudit", names("A47 A48 A49 A50 A51 A52"))

	add("TestUserSessionAuditEndAllAndAtomicRollback", names("end_all mixed selected"))
	add("TestUserSessionAuditRealCommitUnknown", names("end_all selected"))
	add("TestUserSessionAuditRealConcurrentCause", names("rollback_session session_session session_user user_session"))
	add("TestUserSessionAuditRealReceiptFaults", names("attribution_change close mutation_failed panic rows_error scan"))
	add("TestUserSessionAuditSignedReceiptAndAuthorization", names("oa_b oa_oa od_b om_b om_om paa_om pam_b pd0_b pd0_pd0"))
	add("TestUserSessionAuditU1BatchAtomicity", names("U1-09_audit_failure U1-11_mixed_failure U1-11_mixed_success legal_session_batch"))
	add("TestUserSessionAuditU1UserMatrix", names("original_handler signed_http"), names("U1-01_single U1-02_batch U1-03_duplicate U1-04_own_foreign U1-05_all_foreign U1-06_missing U1-06_own_missing U1-07_empty U1-08_malformed"))

	const actors = "oa od om paa pam pd0 pdm"
	const roots = "escalationPolicy rotation schedule service"
	add("TestGlobalOrganizationFourRootReads", pairs(actors, roots))
	add("TestGlobalOrganizationCreateMatrix", pairs(actors, "EscalationPolicy Rotation Schedule Service"))
	add("TestGlobalOrganizationDefaultSingleRootDelete", names("pd0 pdm"), names(roots))
	add("TestGlobalOrganizationForeignNotificationPolicyBoundary", names("oa od om pam pd0 pdm"))
	add("TestGraphQLServiceDeleteF1Roles", pairs("Default DefaultPA OrgAdmin OrgMember PAHomeAdmin PAHomeMember", "service-a service-b"))
	owners := pairs("ORG_ADMIN ORG_MEMBER", "cross_org_false cross_org_true")
	add("TestCMNROwnershipGraphQL", owners, names("mixed_cm mixed_nr nr_before_foreign_cm own_batch service_before_foreign_cm service_before_foreign_nr"))
	add("TestCMNROwnershipStore", owners, pairs("CM NR", "explicit_tx_false explicit_tx_true"),
		names("own_single own_multiple foreign_only mixed multiple_own_foreign duplicate_own missing own_missing mixed_missing empty invalid_uuid over_limit missing_owner invalid_owner nil_owner unauthenticated"))

	const projection = "TestIntegrationKeySecurityProjection"
	add(projection, names("oa paa pd0 selectors independent_lifetimes"))
	s.requireBelow(projection, projection+"/independent_lifetimes", names("expired permanent revoke"))
	add("TestD02S2Fix1UserIsolation", names("oa om paa pam"))
	add("TestCMNROwnershipConcurrent", pairs("CM NR", "delete own_delete metadata_update"))
	var store []string
	for _, prefix := range pairs("CM NR", "tx_false tx_true") {
		store = append(store, pairs(prefix, "multi_org duplicates_missing empty invalid_uuid over_limit default_target multiple_target missing_assignment")...)
	}
	add("TestCMNRPlatformAdminStore", names("ORG_MEMBER ORG_ADMIN"), store)
	add("TestEPB1UserRelationships", names("OrgAdmin PlatformAdminMember PlatformAdminAdmin"),
		pairs("user-home user-other missing-user unassigned restricted", "create update nested legacy-create legacy-update"))
	add("TestSRB1Roles", names("OrgMember OrgAdmin PlatformAdminMember PlatformAdminAdmin"),
		names("active_only current_user_remove notification_clear notification_set participants_add participants_remove participants_reorder participants_replace rotation_create rotation_metadata rule_add_replace rule_remove schedule_create schedule_update temporary_clear temporary_clear_set temporary_set"))
	add("TestGlobalOrganizationReadDirectory", names(actors))
	add("TestGlobalOrganizationCursorAndFallback", names(roots))
	add("TestGlobalOrganizationDefaultOperationBoundary", names("od pd0 pdm"))
	add("TestGlobalOrganizationDefaultUpdateAudit", pairs("paa pam pd0 pdm", "Rotation Schedule Service"))
	add("TestGlobalOrganizationCreateRejections", pairs("EscalationPolicy Rotation Schedule Service", "Default_favorite Default_target Foreign_favorite empty_target missing_PA_target ordinary_Foreign_target unknown_target"))
	add("TestGlobalOrganizationNestedCreateAtomicity", pairs("pam pd0 pdm", "Foreign_participant parent_conflict success target_conflict"))
	add("TestGraphQLRootOrganizationOwnershipFailsClosed", names("Default-restricted_authority missing_canonical_ExecutionContext"), names("delete escalation_policy get_and_search rotation schedule service update"))
	add("TestGraphQLAlertOrganizationRawParents", pairs("logs metadata metadata_value metrics noise pending service state", "21 999"))
	add("TestGraphQLServicePlatformAdminCurrentAndInvalidAuthority", names("Machine PA_mismatch System_over_Human bare_Admin invalid_EC missing missing_EC missing_Requester session_mismatch user_mismatch"))
	add("TestOutboundRecipientInvalidAuthorityAndRoots", names("absent default duplicate-foreign foreign-admin owner-mismatch queued-change service-mismatch unknown-role"))
	add("TestUserDeleteAuditAtomicFailure", names("child_suppressed deferred_commit last_page root_suppressed"))
	add("TestUserDeleteAuditHTTPDeniedRolesAndMissingHome", pairs("ORG_ADMIN ORG_MEMBER", "foreign home self"))
	const operations = "clear rules set set-clear"
	var invalid []string
	for _, prefix := range pairs("member missing zero", "foreign missing own") {
		invalid = append(invalid, pairs(prefix, operations+" rules-update")...)
	}
	add("TestScheduleDataInvalidAuthorityAdmission", invalid)
	add("TestScheduleDataInvalidAuthorityPrecedence", names(operations))
	add("TestScheduleDataOrganizationOuterTransaction", names(operations+" uncommitted-parent-in-caller-transaction"))

	add("TestD09C7CrossRootPrivacy", names("SQLFailure"))
	add("TestD09C7MixedRootTransactionsAndAuthority", names("OrgAdmin OrgMember PlatformAdmin"))
	add("TestD09C7MixedRootUnknownIsolation", names("native_rollback_false native_rollback_true"))
	add("TestD08LC1ConcurrentDependency", pairs("rotation schedule", "deletion_first dependency_first"))
	add("TestD08LC1DeleteBatchRollback", pairs("rotation schedule", "foreign_dependency foreign_root late_missing_EP missing_root"))
	for _, top := range names("TestD08LC1ForeignDependentDelete TestD08LC1PlatformAdminForeignDependency TestD08LC1SameOrganizationCascade") {
		add(top, names("rotation schedule"))
	}
	const commit = "commit_then_error completion_unknown rollback_then_error"
	const transaction = "begin_failed " + commit
	add("TestCMNRDeleteAuditControlledAcknowledgementsOverPostgres", append(pairs("CM NR", transaction), "mixed_root_rejected_before_fault"))
	add("TestEscalationPolicyDeleteAuditControlledCommit", names(transaction))
	add("TestIntegrationKeyDeleteAuditControlledCommitOverPostgres", names(transaction))
	add("TestServiceDeleteAuditSimulatedAcknowledgementsOverRealPostgres", names(transaction+" rollback_unconfirmed"))
	add("TestEPUpdateDeleteAuditControlledCommitUnknownPostgres", pairs("updateEscalationPolicy updateEscalationPolicyStep", commit))
	add("TestScheduleTargetUpdateNativeControlledCommit", names(commit))
	add("TestIntegrationKeyDeleteAuditDeniedAndLimits", names("50 51 foreign member missing"))
	add("TestIntegrationKeyDeleteAuditIsolationCompatibility", names("read_committed repeatable_read serializable"))
	add("TestIntegrationKeyDeleteAuditMixedAtomicity", names("all_typed_key_append_failure all_typed_success cmnr_append_failure key_append_failure key_postcheck_failure late_group_failure schema_missing success"))
	add("TestIntegrationKeyDeleteAuditPartition", names("actual_parent cascade_only human_suppressed_key late_explicit suppressed_key suppressed_parent unrelated"))
	for _, top := range names("TestSRDeleteAuditAllTypedGroupsAtomicity TestUODeleteAuditAllTypedGroupsAtomicity") {
		add(top, names("late_cmnr_failure=false late_cmnr_failure=true"))
	}
	add("TestUserDeleteAuditAllTypedRoots", names("false true"))

	add("TestACK01BoundedOrdering", names("ACK_ACK ACK_Close Close_ACK"))
	add("TestAlertLog", names("DisabledContactMethod NoEPSteps NoImmediateNR NoOnCallUsers NotificationSentSuccess SMSFailure VOICEFailure"))
	add("TestSupportedNotificationRulesAndEscalation", names("automatic_timing_and_finite_repeat manual_escalation_and_notification_rules"))
	add("TestGAlertBundleShrinkBeforeSend", names("no-members sms-single voice-single"))
	add("TestGAlertNotificationResponseCommitUnknown", names("commit_then_error rollback_then_error"))
	add("TestGAlertStaleEmailPathDoesNotSuppressHealthyDispatch", names("bundle deduplicated_single single"))
	add("TestGAlertConcurrentNotificationResponse", names("four_responses_one_ack"))
	add("TestDedupNotifications", names("sms email"))
}

func (s *suiteSpec) requireMigrationCases() {
	names := strings.Fields
	add := s.requireCases
	add("TestPostgresAuditAppenderBoundary1Count", names("ep service"), names("16383 16384 16385"))
	add("TestPostgresAuditAppenderBoundary1Bytes", names("ep service"), names("pg-text go-compact"), names("8388607 8388608 8388609"))

	for _, kind := range names("Service EP Override Rotation Schedule CM NR") {
		roles := names("ORG_ADMIN ORG_MEMBER PLATFORM_ADMIN")
		if kind == "CM" || kind == "NR" {
			roles = append(roles, "stale_assignment", "stale_role")
		}
		add("TestPostgresDeletionEnforcement"+kind+"Authorization", roles)
	}
	add("TestPostgresBoundedAuditTransactions", names("audit-rejected business-rejected deferred-commit-rejected rollback"))
	add("TestPostgresOnCall309Atomicity", names("actual_write_mismatch audit_append audit_constraint channel_mapping deferred_commit json_write"))
	add("TestPostgresOnCall309Concurrency", names("channel next_notification notification schedule_delete temporary user_delete"))
	add("TestPostgresRotationUpdateSafetyConcurrency", names("ep incoming_fk json participant rotation_delete same_update schedule state user user_scope"))
	add("TestPostgresRotationUpdateSafetyAtomicity", names("commit delete extra_effect header missing_receipt retarget_survivor snapshot_detail state_recheck"))
	add("TestPostgresScheduleJSONUpdateConcurrency", names("assignment_writer cleanup_envelope schedule_delete two_writers user_delete"))
	add("TestPostgresServicePolicyUpdateConcurrency", names("action_writer alert_writer authority ep_delete incoming_action incoming_alert incoming_step organization policy_writer relation_writer same_update service_delete state_writer step_writer"))
	add("TestPostgresServicePolicyUpdateAuthorityAndStore", names("caller_transaction foreign_actor foreign_policy member store_transaction"))
	add("TestPostgresServicePolicyUpdateAtomicity", names("audit audit_validation business commit extra_state_effect missing_write retained_policy_graph wrong_policy"))
	add("TestPostgresUpdateInducedSafetyGlobalAuthority", pairs("default foreign_normal", "U01 U02 U03"))
	add("TestPostgresUserSessionRevokeCompletenessAndAppendOnly", names("correct duplicate_identity extra missing observation_detail"))
	add("TestPostgresUserSessionRevokeMigration", names("0 303"))
	add("TestPostgresUserDeleteSessionIdentityAnomalies", names("duplicate locator null other_locator zero"))
	add("TestPostgresUserDeleteSessionIdentityCaptureAndPersistence", names("0 1 3 257"))
	add("TestPostgresUserDeleteSessionIdentityFaultAtomicity", names("append_fault invalid_snapshot live_session missing_binding raw_identity success wrong_parent"))
	add("TestPostgresUserDeleteSessionIdentityUserAdmission", names("human_admin system"))
	add("TestPostgresUserDeleteSessionIdentityValidators", names("fraction_version historical_v1 missing raw_field string_version unknown v2 wrong_type zero"))
	add("TestPostgresUserDeleteSessionReplayCommitted", names("1 257"))
	add("TestPostgresUserDeleteSessionReplayConcurrent", names("bounded_timeout commit rollback"))
	add("TestPostgresUserDeleteSessionReplayRejected", names("declared_count effect_id manifest missing_effect missing_event payload raw_id resource_key root_event root_payload safe_identity unknown_version"))
	const updates = "U01 U02 U03"
	add("TestPostgresUpdateInducedSafetyAtomicity", pairs(updates, "commit detail header write"))
	add("TestPostgresUpdateInducedSafetyAuthorizationHTTP", names(updates))
	add("TestPostgresUpdateInducedSafetyConcurrency", append(pairs(updates, "child_writer root_delete same_update"), "U02/non_destructive", "U02/parent_scope", "U03/json_writer"))
}
