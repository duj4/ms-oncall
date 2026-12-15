//go:build unix

package main

import "strings"

// These are the finite inputs of the tables, loops and helpers in the
// corresponding test files. Each dimension is one t.Run call. Include
// branches after fallible setup, even if setup currently fails.
func (s *suiteSpec) requireMigrationTables() {
	names := strings.Fields
	add := s.requireCases

	// auth_subject_delete_audit_postgres_test.go
	add("TestPostgresAuthSubjectDeleteMigration", names("0 302"))

	// deletion_cm_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementCMBundleBoundary", names("root_bundle bundled_child incoming_non_fk"))
	add("TestPostgresDeletionEnforcementCMBusiness", names("0 1 3"))
	add("TestPostgresDeletionEnforcementCMDiscoveryWindow", names("owner sibling_identity new_sibling verification subscription message auth_subject"))
	add("TestPostgresDeletionEnforcementCMMessageLogReference", names("log_parent message_only_alert"))
	add("TestPostgresDeletionEnforcementCMDeleteFirst", names("new_nr new_cm new_cycle cm_disabled cm_pending nr_delay nr_parent nr_delete cycle_state alert_state new_owned_nr "+
		"verification_upsert root_disabled root_pending owned_nr_delay verification_update verification_cleanup "+
		"verify_enable subscription_update new_subscription message_update new_message auth_subject_update new_auth_subject "+
		"status_setting message_history new_history owner_scope service_scope schedule_scope policy_scope channel_scope"))
	add("TestPostgresDeletionEnforcementCMWriterFirst", names("new_nr new_cm new_cycle cm_disabled cm_pending nr_delay nr_parent nr_delete cycle_state alert_state new_owned_nr "+
		"verification_upsert root_disabled root_pending owned_nr_delay verification_update verification_cleanup "+
		"verify_enable subscription_update new_subscription message_update new_message auth_subject_update new_auth_subject "+
		"status_setting message_history new_history owner_scope service_scope schedule_scope policy_scope channel_scope"))
	add("TestPostgresDeletionEnforcementCMGuardLifecycle", names("after_locks_before_witness after_witness before_locks"))
	add("TestPostgresDeletionEnforcementCMIndependent", names("falsealert falsekey falseother_org_service falseother_owner_cm falseother_owner_nr falserotation truealert truekey "+
		"trueother_org_service trueother_owner_cm trueother_owner_nr truerotation"))

	// deletion_collectors_fault_postgres_test.go
	add("TestPostgresDeletionCollectorsReadOnlyAndFaults", names("success query-failure stream-failure authorization-denied"))

	// deletion_collectors_postgres_test.go
	add("TestPostgresDeletionCollectorsRootGraphs", names("1 2 5 7 9 10 11 12 13"))

	// deletion_collectors_temporal_postgres_test.go
	add("TestPostgresDeletionCollectorsTemporalFragments", names("active future ended"))

	// deletion_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementNRIndependent", names("other_owner_cm other_org_service unrelated_rotation unrelated_key unrelated_alert"))
	add("TestPostgresDeletionEnforcementNRMembershipWindow", names("cm nr cycle"))
	add("TestPostgresDeletionEnforcementNRParentDiscoveryWindow", names("parent owner sibling_identity"))
	add("TestPostgresDeletionEnforcementNRScopeAndIntegrity", names("actor_role owner_role actor_assignment owner_assignment organization normal_organization"))
	add("TestPostgresDeletionEnforcementNRFailClosed", names("service policy schedule rotation cm nr key override user"))
	add("TestPostgresDeletionEnforcementNRDeleteFirst", names("new_nr new_cm new_cycle cm_disabled cm_pending nr_delay nr_parent nr_delete cycle_state alert_state"))
	add("TestPostgresDeletionEnforcementNRWriterFirst", names("new_nr new_cm new_cycle cm_disabled cm_pending nr_delay nr_parent nr_delete cycle_state alert_state"))
	add("TestPostgresDeletionEnforcementNRGuardLifecycle", names("after_locks_before_witness after_witness before_locks"))

	// deletion_ep_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementEPGuardLifecycle", names("before_locks after_locks after_witness"))
	add("TestPostgresDeletionEnforcementEPUnsupported", names("open_history closed_history message channel label active_state closed_state foreign_step_state"))
	add("TestPostgresDeletionEnforcementEPDeleteFirst", names("step_insert_store step_delete_raw step_number_store step_delay_store step_move action_insert_gadb action_delete "+
		"action_retarget action_move policy_update service_create_store service_retarget_store favorite_insert "+
		"favorite_owner favorite_delete user_target target_assignment schedule_target rotation_target organization "+
		"other_ep_step_insert history_insert"))
	add("TestPostgresDeletionEnforcementEPWriterFirst", names("step_insert_store step_delete_raw step_number_store step_delay_store step_move action_insert_gadb action_delete "+
		"action_retarget action_move policy_update service_create_store service_retarget_store favorite_insert "+
		"favorite_owner favorite_delete user_target target_assignment schedule_target rotation_target organization "+
		"other_ep_step_insert history_insert"))
	add("TestPostgresDeletionEnforcementEPBusiness", names("false true"))
	add("TestPostgresDeletionEnforcementEPControllerMissingWindow", names("false true"))
	add("TestPostgresDeletionEnforcementEPIndependent", names("delete_cm delete_key delete_nr delete_organization delete_rotation delete_schedule delete_service writer_cm "+
		"writer_key writer_nr writer_organization writer_rotation writer_schedule writer_service"))
	add("TestPostgresDeletionEnforcementEPServiceBlock", names("1_active 1_closed 1_none 1_triggered 2_active 2_closed 2_none 2_triggered"))

	// deletion_integrationkey_concurrency_postgres_test.go
	add("TestPostgresDeletionEnforcementIntegrationKeyIndependent", names("delete_contact_method delete_ep delete_foreign_org delete_foreign_service delete_key_create "+
		"delete_notification_rule delete_override delete_rotation delete_schedule delete_sibling_key writer_contact_method "+
		"writer_ep writer_foreign_org writer_foreign_service writer_key_create writer_notification_rule writer_override "+
		"writer_rotation writer_schedule writer_sibling_key"))
	add("TestPostgresDeletionEnforcementIntegrationKeyWriters", names("delete_actor delete_alert_status delete_assignment delete_key_delete delete_key_reparent delete_key_update "+
		"delete_log_ep delete_log_many delete_log_service delete_normal_organization delete_organization "+
		"delete_service_delete delete_service_scope delete_service_update writer_actor writer_alert_status "+
		"writer_assignment writer_key_delete writer_key_reparent writer_key_update writer_log_ep writer_log_many "+
		"writer_log_service writer_normal_organization writer_organization writer_service_delete writer_service_scope "+
		"writer_service_update"))

	// deletion_integrationkey_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementIntegrationKeyFailClosed", names("orphan_history cross_org_history member foreign stale_actor mixed budget"))
	add("TestPostgresDeletionEnforcementIntegrationKeyGuard", names("before_locks after_locks after_certified"))
	add("TestPostgresDeletionEnforcementIntegrationKeyBusiness", names("email generic grafana prometheusAlertmanager site24x7"))

	// deletion_override_concurrency_postgres_test.go
	add("TestPostgresDeletionEnforcementOverrideInvalidAndMixed", names("foreign_add foreign_remove missing_assignment unknown_user invalid_time infinite_time equal_users missing_schedule "+
		"missing_user"))
	add("TestPostgresDeletionEnforcementOverrideObservation", names("start end"))
	add("TestPostgresDeletionEnforcementOverrideWriters", names("delete_active_to_ended delete_add_user delete_assignment delete_assignment_scope delete_cleanup delete_create "+
		"delete_delete delete_end delete_ended_to_future delete_find_for_update delete_find_unscoped "+
		"delete_foreign_override delete_normal_organization delete_organization delete_remove_assignment_scope "+
		"delete_remove_user delete_reparent delete_schedule_delete delete_schedule_scope delete_start "+
		"delete_unscoped_reparent delete_update delete_user_role writer_active_to_ended writer_add_user writer_assignment "+
		"writer_assignment_scope writer_cleanup writer_create writer_delete writer_end writer_ended_to_future "+
		"writer_find_for_update writer_find_unscoped writer_foreign_override writer_normal_organization writer_organization "+
		"writer_remove_assignment_scope writer_remove_user writer_reparent writer_schedule_delete writer_schedule_scope "+
		"writer_start writer_unscoped_reparent writer_update writer_user_role"))

	// deletion_override_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementOverrideBusiness", names("active future ended add_only remove_only"))
	add("TestPostgresDeletionEnforcementOverrideCleanup", names("cleanup delete"))
	add("TestPostgresDeletionEnforcementOverrideGuardLifecycle", names("before_locks after_locks after_witness"))
	add("TestPostgresDeletionEnforcementOverrideIndependent", names("delete_cm delete_ep delete_key delete_nr delete_organization delete_rotation delete_schedule delete_service "+
		"delete_user writer_cm writer_ep writer_key writer_nr writer_organization writer_rotation writer_schedule "+
		"writer_service writer_user"))

	// deletion_preview_consistency_postgres_test.go
	add("TestPostgresDeletionPreviewStaticAuditConsistency", names("service_message schedule_history_open schedule_history_ended user_closed_cycle"))

	// deletion_preview_postgres_test.go
	add("TestPostgresDeletionPreviewPoliciesPaginationAndReadOnly", names("CONTACT_METHOD ESCALATION_POLICY INTEGRATION_KEY NOTIFICATION_RULE SCHEDULE SERVICE USER USER_OVERRIDE"))

	// deletion_rotation_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementRotationGuardLifecycle", names("before_locks after_locks after_witness"))
	add("TestPostgresDeletionEnforcementRotationScope", names("rule_foreign action_foreign rule_orphan action_orphan organization_missing favorite_owner_assignment_missing"))
	add("TestPostgresDeletionEnforcementRotationIndependent", names("delete_cm delete_ep delete_key delete_nr delete_organization delete_rotation delete_schedule delete_service "+
		"delete_user writer_cm writer_ep writer_key writer_nr writer_organization writer_rotation writer_schedule "+
		"writer_service writer_user"))
	add("TestPostgresDeletionEnforcementRotationReferenceWriters", names("delete_action_away delete_action_create delete_action_delete delete_action_reparent delete_action_to "+
		"delete_ep_scope delete_rule_away delete_rule_create delete_rule_delete delete_rule_reparent delete_rule_to "+
		"delete_rule_update delete_schedule_scope writer_action_away writer_action_create writer_action_delete "+
		"writer_action_reparent writer_action_to writer_ep_scope writer_rule_away writer_rule_create writer_rule_delete "+
		"writer_rule_reparent writer_rule_to writer_rule_update writer_schedule_scope"))
	add("TestPostgresDeletionEnforcementRotationStateWriters", names("delete_active delete_delete delete_engine_update delete_insert delete_reorder delete_root_then_tables "+
		"delete_state_update delete_user writer_active writer_delete writer_engine_update writer_insert writer_reorder "+
		"writer_root_then_tables writer_state_update writer_user"))
	add("TestPostgresDeletionEnforcementRotationMissingWindow", pairs("legacy=false legacy=true", "existing=false existing=true"))

	// deletion_rotation_fk_cascade_postgres_test.go
	add("TestPostgresDeletionEnforcementRotationFKCascadeStateBoundary", names("participants-1/active-0 participants-2/active-0 participants-2/active-1 participants-5/active-0 "+
		"participants-5/active-1 participants-5/active-2 participants-5/active-3 participants-5/active-4"))

	// deletion_rotation_populated_postgres_test.go
	add("TestPostgresDeletionEnforcementRotationPopulatedCommit", names("count=1/active=0 count=2/active=0 count=2/active=1 count=5/active=0 count=5/active=1 count=5/active=2 "+
		"count=5/active=3 count=5/active=4"))

	// deletion_rotation_populated_references_postgres_test.go
	add("TestPostgresDeletionEnforcementRotationPopulatedReferences", names("delete_action_away delete_action_create delete_action_remove delete_action_to delete_rule_away delete_rule_create "+
		"delete_rule_remove delete_rule_to writer_action_away writer_action_create writer_action_remove writer_action_to "+
		"writer_rule_away writer_rule_create writer_rule_remove writer_rule_to"))

	// deletion_rotation_populated_safety_postgres_test.go
	add("TestPostgresDeletionEnforcementRotationPopulatedInvalid", names("foreign_participant reverse_foreign_state missing_participant position missing_user missing_assignment "+
		"foreign_user missing_state count legacy_version unknown_version infinite_shift state_identity participant_identity"))
	add("TestPostgresDeletionEnforcementRotationPopulatedVersions", names("active shift user reorder add delete state_identity"))
	add("TestPostgresDeletionEnforcementRotationPopulatedWriters", names("delete_active delete_add delete_delete delete_reorder delete_runtime delete_shift delete_update delete_user "+
		"writer_active writer_add writer_delete writer_reorder writer_runtime writer_shift writer_update writer_user"))

	// deletion_rotation_state_contract_postgres_test.go
	add("TestPostgresDeletionEnforcementRotationStateFix1Contract", names("participants-1/active-0 participants-2/active-0 participants-2/active-1 participants-5/active-0 "+
		"participants-5/active-1 participants-5/active-2 participants-5/active-3 participants-5/active-4"))

	// deletion_schedule_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementScheduleGuardLifecycle", names("before_locks after_locks after_witness"))
	add("TestPostgresDeletionEnforcementScheduleJSONFailClosed", names("null empty wrong_type null_array missing_user invalid_uuid nonexistent_user bad_start bad_end zero_interval "+
		"unknown_member disjoint_shift crossing_shift oncall_time budget"))
	add("TestPostgresDeletionEnforcementScheduleDeleteFirst", names("rule_create_store rule_update_store rule_delete_raw rule_retarget rule_reparent override_create_store "+
		"override_ended_to_future_store override_reparent override_delete_sql set_temporary_store set_clear_temporary_store "+
		"clear_temporary_store set_oncall_store engine_select_update engine_set_data data_notification_migration "+
		"cleanup_select_update cleanup_skip envelope_rewrite envelope_reparent envelope_delete favorite_insert "+
		"favorite_owner favorite_delete root_update user_target user_assignment rotation_target organization history_insert "+
		"message_insert"))
	add("TestPostgresDeletionEnforcementScheduleWriterFirst", names("rule_create_store rule_update_store rule_delete_raw rule_retarget rule_reparent override_create_store "+
		"override_ended_to_future_store override_reparent override_delete_sql set_temporary_store set_clear_temporary_store "+
		"clear_temporary_store set_oncall_store engine_select_update engine_set_data data_notification_migration "+
		"cleanup_select_update cleanup_skip envelope_rewrite envelope_reparent envelope_delete favorite_insert "+
		"favorite_owner favorite_delete root_update user_target user_assignment rotation_target organization history_insert "+
		"message_insert"))
	add("TestPostgresDeletionEnforcementScheduleControllerMissingWindow", names("false true"))
	add("TestPostgresDeletionEnforcementScheduleActionWriters", names("delete_add_store delete_delete_store delete_retarget_away delete_retarget_to writer_add_store writer_delete_store "+
		"writer_retarget_away writer_retarget_to"))
	add("TestPostgresDeletionEnforcementScheduleIndependent", names("delete_cm delete_key delete_nr delete_organization delete_rotation delete_schedule delete_service delete_user "+
		"writer_cm writer_key writer_nr writer_organization writer_rotation writer_schedule writer_service writer_user"))

	// deletion_schedule_writers_postgres_test.go
	add("TestPostgresDeletionEnforcementScheduleEnvelopeWindow", names("rewrite reparent delete"))
	add("TestPostgresDeletionEnforcementScheduleMissingEnvelope", names("delete_raw_insert delete_store_insert writer_raw_insert writer_store_insert"))
	add("TestPostgresDeletionEnforcementScheduleManagers", names("cleanup_delete cleanup_writer engine_delete engine_writer engine_notification_migration_delete "+
		"engine_notification_migration_writer"))

	// deletion_service_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementServiceBusiness", names("none triggered active closed"))
	add("TestPostgresDeletionEnforcementServiceGuardLifecycle", names("before_locks after_locks after_witness"))
	add("TestPostgresDeletionEnforcementServicePolicyProtection", names("referenced_policy mixed_partial mixed_complete"))
	add("TestPostgresDeletionEnforcementServiceUnsupported", names("pending_message historical_message label external_status_bundle"))
	add("TestPostgresDeletionEnforcementServiceDeleteFirst", names("service_update service_policy_retarget policy_update step_update action_update step_insert action_insert "+
		"policy_new_service_reference key_insert key_update key_retarget favorite_insert favorite_owner favorite_delete "+
		"alert_summary closed_alert_insert cycle_state cycle_insert execution_state execution_delete alert_metadata "+
		"alert_subscription message_insert log_alert log_key owner_user owner_assignment organization"))
	add("TestPostgresDeletionEnforcementServiceWriterFirst", names("service_update service_policy_retarget policy_update step_update action_update step_insert action_insert "+
		"policy_new_service_reference key_insert key_update key_retarget favorite_insert favorite_owner favorite_delete "+
		"alert_summary closed_alert_insert cycle_state cycle_insert execution_state execution_delete alert_metadata "+
		"alert_subscription message_insert log_alert log_key owner_user owner_assignment organization"))
	add("TestPostgresDeletionEnforcementServiceControllerMissingWindow", names("false true"))
	add("TestPostgresDeletionEnforcementServiceIndependent", names("delete_alert delete_cm delete_key delete_nr delete_other_org_service delete_rotation writer_alert writer_cm "+
		"writer_key writer_nr writer_other_org_service writer_rotation"))
	add("TestPostgresDeletionEnforcementServiceAlertCreate", names("create_delete create_writer raw_fk_delete raw_fk_writer upsert_delete upsert_writer"))
	add("TestPostgresDeletionEnforcementServiceScopedAlertStatusWriters", names("many_delete many_writer service_delete service_writer tx_delete tx_writer"))

	// deletion_user_availability_postgres_test.go
	add("TestPostgresDeletionEnforcementUserIndependentWriters", pairs("delete writer", "cm key nr other_user override participant policy rotation schedule service"))

	// deletion_user_closure_postgres_test.go
	add("TestPostgresDeletionEnforcementUserBlockAndHistory", names("action rule participant active_override future_override active_json future_json active_cycle closed_cycle "+
		"ended_override ended_json history_identity"))
	add("TestPostgresDeletionEnforcementUserInvalidClosure", names("assignment verification calendar message key_attribution cross_cm_nr cross_cm_subject json_unknown json_scope "+
		"session_identity session_collision canceled"))

	// deletion_user_concurrency_postgres_test.go
	add("TestPostgresDeletionEnforcementUserBlockedWriters", pairs("delete writer", "action_delete override_delete override_update participant_delete participant_reorder participant_user_update rule_delete"))
	add("TestPostgresDeletionEnforcementUserWriters", pairs("delete writer", "action_create action_retarget assignment_delete assignment_update basic_create basic_delete basic_update cm_create cm_delete cm_update nr_create nr_delete nr_update override_create override_retarget participant_create participant_retarget rule_create rule_retarget session_create session_delete session_update subject_create subject_delete user_role user_update"))

	// deletion_user_enforcement_postgres_test.go
	add("TestPostgresDeletionEnforcementUserGuard", names("uncertified rollback_locked rollback_certified consume_rollback generation other_tx other_root wrong_selector"))
	add("TestPostgresDeletionEnforcementUserBusiness", names("cm0-nr0-sessionfalse cm0-nr0-sessiontrue cm1-nr0-sessionfalse cm1-nr1-sessionfalse cm1-nr1-sessiontrue "+
		"cm3-nr2-sessionfalse"))

	// deletion_user_json_postgres_test.go
	add("TestPostgresDeletionEnforcementUserJSONLateWriter", names("old_read shared_lock"))
	add("TestPostgresDeletionEnforcementUserScopeWriters", pairs("delete writer", "normal organization parent"))

	// deletion_user_phase_a_postgres_test.go
	add("TestPostgresDeletionUserPhaseAJSONUserLockGap", names("user_lock_first writer_first"))

	// ep_update_delete_audit_postgres_test.go
	add("TestPostgresEPUpdateDeleteAudit305InstallUpgradeAndCompatibility", names("0 304"), pairs("updateEscalationPolicy updateEscalationPolicyStep", "correct wrong_operation wrong_root missing_policy wrong_effect_root wrong_target_org wrong_parent wrong_cause duplicate_object duplicate_effect_id derived_type empty_success unknown_json_key"))

	// escalation_policy_delete_audit_postgres_test.go
	add("TestPostgresEscalationPolicyDeleteClosedEffects", names("unknown_key unknown_type null_id zero_id wrong_root wrong_target negative_step mixed_type_fields wrong_parent"))
	add("TestPostgresEscalationPolicyDeleteAuditSchemaAndReplay", names("298 299"), names("root_type cause schema_version operation record_kind root_id effects_version target_organization_id "+
		"target_org_resolution actor_kind authority_source provenance deletion_mechanism outcome reason_code actor_id "+
		"occurred_at"))

	// existing_root_global_audit_postgres_integration_test.go
	add("TestPostgresExistingRootGlobalAuditUpgrade", names("ordinary_foreign member untrusted_source missing_target unknown"))

	// g_alert_postgres_test.go
	add("TestPostgresGAlertUpgradeAndNotificationLifecycle", names("individual combined"))

	// history_test.go
	add("TestCanonicalHistoryRejectsCorruption", names("duplicate_canonical_migration_ID duplicate_migration_name missing_embedded_SQL checksum_mismatch "+
		"unexpected_embedded_migration invalid_provenance_enum upstream_provenance_with_MS_OnCall_source "+
		"MS_OnCall_provenance_with_upstream_source unknown_source_kind invalid_source_metadata missing_adaptation_evidence "+
		"missing_provenance_Foundation_designation unknown_provenance_Foundation_designation "+
		"provenance_Foundation_is_not_MS_OnCall duplicate_provenance_identity duplicate_canonical_position "+
		"mismatched_dependency_bundle mismatched_dependency_migration mismatched_dependency_checksum "+
		"missing_dependency_evidence missing_bundle_dependency"))
	add("TestCanonicalHistoryRejectsIncompleteOrContradictoryAdaptation", names("missing_adaptation_evidence missing_upstream_dependency adaptation_mislabeled_as_upstream_source"))
	add("TestCanonicalHistoryRequiresExactCanonicalJSONFields", names("valid_exact_canonical_spellings uppercase_Foundation_key_before_exact_key "+
		"mixed-case_Foundation_key_after_exact_key nested_bundle_case-fold_collision nested_source_case-fold_collision "+
		"migration_entry_case-fold_collision unknown_nested_bundle_field"))
	add("TestProvenanceSourceKindCompatibilityMatrix", names("adopted_upstream_GoAlert MS_OnCall_checkpoint upstream_provenance_with_MS_OnCall_source "+
		"MS_OnCall_provenance_with_upstream_source unknown_provenance unknown_source_kind"))

	// integration_key_delete_audit_postgres_test.go
	for _, root := range []string{"TestPostgresIntegrationKeyDeleteAuditSchemaAndReplay", "TestPostgresForwardKeyHistory"} {
		add(root, names("297 298"), names("root_type cause schema_version operation record_kind root_resource_id parent_service_id target_organization_id "+
			"target_org_resolution actor_kind authority_source provenance deletion_mechanism outcome reason_code actor_id "+
			"occurred_at"))
	}

	// oncall_json_update_postgres_test.go
	add("TestPostgresOnCall309GraphQL", names("remove_one clear multiple_remove channel mode_to_timed mode_to_change time weekdays_trim weekdays_expand "+
		"equivalent reorder add add_remove reuse_id omit_id"))
	for _, root := range []string{"TestPostgresOnCall309MigrationAndConstraints", "TestPostgresForwardOnCallAudit"} {
		add(root, names("version root_delete legacy root_type scope root_org envelope before_missing after_missing shape missing_effect "+
			"forged_effect count duplicate_effect invalid_rule bad_channel bad_time incomplete extra_private_field"))
	}

	// oncall_json_update_safety_postgres_test.go
	add("TestPostgresOnCall309LockedFreshRead", names("temporary next_notification channel rules scope"))

	// postgres_integration_test.go
	add("TestPostgresInterruptedFreshInstallDeterministicProvenance", names("zero_historical_migrations middle_historical_prefix immediately_before_Foundation"))
	add("TestPostgresProvenanceOriginAndLedgerCorruptionFailClosed", names("pre-ledger_origin_changed_to_canonical_execution Foundation_origin_changed_to_pre-ledger_bootstrap "+
		"invalid_origin_enum upstream_provenance_paired_with_MS_OnCall_source "+
		"MS_OnCall_provenance_paired_with_upstream_source partial_ledger Foundation_provenance_missing"))

	// provenance_test.go
	add("TestValidateAppliedHistoryRejectsDurableProvenanceDrift", names("missing_durable_provenance unknown_durable_provenance duplicate_durable_position canonical_order_divergence "+
		"checksum_disagreement provenance_disagreement source_disagreement upstream_durable_row_with_MS_OnCall_source_kind "+
		"MS_OnCall_durable_row_with_upstream_source_kind predecessor_disagreement invalid_record_origin "+
		"pre-ledger_migration_incorrectly_claims_canonical_execution "+
		"Foundation_migration_incorrectly_claims_pre-ledger_bootstrap "+
		"post-Foundation_migration_incorrectly_claims_pre-ledger_bootstrap applied_timestamp_disagreement"))
	add("TestValidateAppliedHistoryRejectsInvalidGorpState", names("unknown_applied_migration missing_applied_migration_gap duplicate_applied_migration"))
	add("TestValidateAppliedHistoryRejectsProvenanceTableContradictions", names("Foundation_migration_applied_but_table_missing table_exists_before_Foundation_migration"))
	add("TestValidateAppliedHistoryAcceptsPreLedgerPrefixesAndDurableProvenance", names("pre-ledger-prefix-00 pre-ledger-prefix-01 pre-ledger-prefix-02"))

	// resource_root_organization_ownership_postgres_integration_test.go
	add("TestPostgresResourceRootOrganizationOwnershipMigration", names("clean_chain_constraints_and_foreign_keys populated_position_280_fails_atomically "+
		"empty_and_populated_lower_target_refusal lower_target_refused_while_create_is_uncommitted"))
	add("TestPostgresResourceRootOrganizationScopedCRUD", names("service schedule rotation policy alternate_scoped_materialization existing_actor_permission_remains_independent"))

	// rotation_update_authorization_postgres_test.go
	add("TestPostgresRotationUpdateSafetyPlatformAdmin", names("foreign_normal default"))

	// rotation_update_concurrency_postgres_test.go
	add("TestPostgresRotationUpdateSafetyWriterFirstRecheck", names("participant dependency user"))

	// rotation_update_safety_postgres_test.go
	add("TestPostgresRotationUpdateSafetyBusiness", names("scalar same add reorder replace_only one many clear mixed duplicate explicit_active"))
	add("TestPostgresRotationUpdateSafetyDrift", names("intent add retarget remove state config user rule action scope"))
	add("TestPostgresRotationUpdateSafetyUnsupportedAndStore", names("v1 missing_state foreign missing_user invalid_user participant_as_user missing_rotation invalid_rotation"))

	// schedule_data_user_cooperation_postgres_test.go
	add("TestPostgresUserJSONCleanupRetainsValidAndStoreCompetition", names("cleanup store"))
	add("TestPostgresUserJSONInsertConflictAndLateWriter", names("unique_conflict late_user_lock"))
	add("TestPostgresUserJSONInvalidRetainedEnvelope", names("null [] {} \"bad\" 1 true [null] unknown_envelope unknown_shift invalid_user missing_user invalid_time incomplete "+
		"budget normal_empty_shifts"))
	add("TestPostgresUserJSONMultipleUsersScopeAndVersion", names("cross_org no_assignment unknown_user"))
	add("TestPostgresUserJSONBackgroundCooperation", pairs("cleanup_rewrite cleanup_skip manager_rewrite manager_rules", "delete writer"))
	add("TestPostgresUserJSONIndependentWriters", names("contact_method/independent/commit contact_method/independent/rollback contact_method/json/commit "+
		"contact_method/json/rollback escalation_policy/independent/commit escalation_policy/independent/rollback "+
		"escalation_policy/json/commit escalation_policy/json/rollback integration_key/independent/commit "+
		"integration_key/independent/rollback integration_key/json/commit integration_key/json/rollback "+
		"notification_rule/independent/commit notification_rule/independent/rollback notification_rule/json/commit "+
		"notification_rule/json/rollback other_organization_user/independent/commit "+
		"other_organization_user/independent/rollback other_organization_user/json/commit "+
		"other_organization_user/json/rollback rotation/independent/commit rotation/independent/rollback "+
		"rotation/json/commit rotation/json/rollback same_organization_schedule/independent/commit "+
		"same_organization_schedule/independent/rollback same_organization_schedule/json/commit "+
		"same_organization_schedule/json/rollback service/independent/commit service/independent/rollback "+
		"service/json/commit service/json/rollback unrelated_schedule/independent/commit "+
		"unrelated_schedule/independent/rollback unrelated_schedule/json/commit unrelated_schedule/json/rollback "+
		"user_override/independent/commit user_override/independent/rollback user_override/json/commit "+
		"user_override/json/rollback"))
	add("TestPostgresUserJSONManagerRepeatableRead", pairs("manager_rewrite manager_rules", "delete update"))
	add("TestPostgresUserJSONScopeLocks", names("assignment/scope assignment/writer normal/scope normal/writer organization/scope organization/writer parent/scope "+
		"parent/writer user/scope user/writer parent_changed_after_authorization"))
	add("TestPostgresUserJSONStoreCooperation", pairs("clear clear_scoped clear_set clear_set_scoped rules rules_scoped set set_scoped", "delete_commit delete_rollback writer_commit writer_rollback"))

	// schedule_json_update_authorization_postgres_test.go
	add("TestPostgresScheduleJSONUpdatePlatformAdmin", names("foreign_normal default"))

	// schedule_json_update_contract_postgres_test.go
	add("TestPostgresScheduleJSONMigration308AndRawConstraints", names("version root_delete root mode actor missing_actor zero_identity empty_envelope null_before wrong_shape null_after "+
		"invalid_range outside_range missing_effect wrong_count duplicate_effect bad_source added_in_clear "+
		"incomplete_projection unknown_field shift_without_temporary"))

	// schedule_json_update_postgres_test.go
	add("TestPostgresScheduleJSONUpdateGraphQL", names("set set_clear clear empty_shifts active_clear"))
	add("TestPostgresScheduleJSONUpdateStoreBypassAndRollback", names("set set_scoped clear_set clear_set_scoped clear clear_scoped json_write audit_append audit_constraint "+
		"deferred_commit actual_write_mismatch"))

	// schedule_json_update_temporal_postgres_test.go
	add("TestPostgresScheduleJSONUpdateTemporalSemantics", names("split trim half_open_noop adjacent_merge user_replace overlap_replace same_user_disjoint equivalent_reorder "+
		"offset_DST_and_validation"))

	// schedule_rotation_delete_audit_postgres_test.go
	add("TestPostgresSRDeleteClosedEffects", names("unknown_field unknown_detail wrong_operation wrong_type zero_uuid state_parent state_extra observation_effects "+
		"wrong_actor"))
	add("TestPostgresSRDeleteSchemaReplayAndAtomicity", names("299 300"))

	// schedule_rotation_update_audit_postgres_integration_test.go
	add("TestPostgresBoundedAuditDedupeAndConstraints", names("attempt request actor authority-role org-role system target home-and-target-org operation fields row-effect "+
		"outcome time before-user after-user state-id state-version state-shift state-absence participant-effects "+
		"zero-event zero-actor missing-actor untrusted-authority foreign-human missing-target-org bad-operation "+
		"bad-target-type unknown-success member-success schema-version mask outcome-reason missing-effects effect-count "+
		"effect-array-length effect-array-null effect-array-zero effect-negative-position effect-lower-bound "+
		"effect-state-partial effect-state-target effect-state-position effect-state-infinite effect-on-failure"))
	add("TestPostgresBoundedAuditHistoryFailClosed", names("unknown missing missing-provenance wrong-checksum wrong-source out-of-order"))
	add("TestPostgresBoundedAuditRotationEffects", names("scalar-shift-start add-duplicate-user replace-user reorder set-active remove clear empty-no-change"))

	// schedule_target_update_delete_audit_postgres_test.go
	add("TestPostgresScheduleTargetUpdate306ClosedValidator", names("correct rotation wrong_root wrong_org wrong_parent wrong_target duplicate_rule duplicate_effect empty_success "+
		"extra_key extra_detail root_cause effect_cause failed_effects failure_empty"))
	add("TestPostgresScheduleTargetUpdate306FreshForwardCompatibility", names("0 305"))

	// service_cascade_postgres_test.go
	for _, root := range []string{"TestPostgresServiceCascadePG17HistoryAndPG19KeyIdentity", "TestPostgresForwardCascadeHistory"} {
		add(root, names("294 295 296"))
	}
	add("TestPostgresServiceCascadePG18StrictEnvelopeAndU05Replay", names("execution request attempt time effect provenance actor root legacy version execution#01 extra_key whitelist "+
		"fraction overflow duplicate order owner target object failed_nonempty"))

	// service_delete_audit_postgres_test.go
	add("TestPostgresServiceDeleteAuditFreshAndInvalidEvents", names("version operation nil_event nil_attempt nil_request nil_actor missing_actor missing_home unknown_source machine "+
		"ordinary_foreign member_committed default_target unpaired_target unpaired_service default_mismatch false_reason "+
		"infinite_time unknown_committed"))

	// service_policy_update_concurrency_postgres_test.go
	add("TestPostgresServicePolicyUpdateWriterFirstRecheck", names("service_wait policy state alert organization authority"))

	// service_policy_update_postgres_test.go
	add("TestPostgresServicePolicyUpdateBusiness", names("none closed triggered active mixed"))
	add("TestPostgresServicePolicyUpdateCompatibilityHTTP", names("omitted null same scalar empty collection missing_policy invalid_policy missing_service"))
	add("TestPostgresServicePolicyUpdateConfirmationAndDrift", names("missing unacknowledged missing_version forged tampered intent root relationship policy step alert state authority "+
		"actor organization retired_signer"))
	add("TestPostgresServicePolicyUpdatePlatformAdminHTTP", names("org_admin normal default"))
	add("TestPostgresServicePolicyUpdateUnsupportedState", names("closed_state foreign_step unencodable_timestamp"))

	// universal_integration_key_decommission_postgres_test.go
	add("TestPostgresUniversalIntegrationKeyDecommission", names("retired_key_without_config config_on_traditional_key"))

	// update_induced_enforcement_postgres_test.go
	add("TestPostgresUpdateInducedSafetyBlockAndUnsupported", names("active closed history"))
	add("TestPostgresUpdateInducedSafetyBusiness", names("U01 U02 U03"))
	add("TestPostgresUpdateInducedSafetyCanonicalDiffs", names("U01_reorder_then_remove U02_set_order_duplicates_and_addition U03_real_positional_ids"))
	add("TestPostgresUpdateInducedSafetyDesiredTargets", names("missing foreign unregistered state_changed valid_user valid_schedule valid_rotation"))
	add("TestPostgresUpdateInducedSafetyStateChangeDuringExecution", names("U01 U02 U03"))
	add("TestPostgresUpdateInducedSafetyStoreBypass", names("step_legacy step_receipt action_legacy action_receipt rule_legacy rule_receipt"))
	add("TestPostgresUpdateInducedSafetyTransientFailureNoReplay", names("40001 40P01"))
	add("TestPostgresUpdateInducedSafetyUnsupportedScope", names("U02_channel_system_and_human_boundary U03_foreign_historical_target"))
	add("TestPostgresUpdateInducedSafetyDrift", pairs("U01 U02 U03", "add modify remove"))

	// user_cmnr_delete_audit_postgres_test.go
	add("TestPostgresCMNRDeleteAuditUpgradeReplayAndStrictSQL", names("unknown_key float overflow zero_owner duplicate object represented unknown_success false_reason missing_provenance "+
		"wrong_root invalid_related"))

	// user_delete_audit_postgres_test.go
	add("TestPostgresUserDeleteMigration302", names("0 301"))

	// user_delete_constraints_postgres_test.go
	add("TestPostgresUserDeleteDetailCompleteness", names("zero one 257 missing extra_ordinal wrong_declared duplicate_ordinal duplicate_resource wrong_cause unknown_key "+
		"wrong_bytes"))
	add("TestPostgresUserDeleteV1AndCauseConstraints", names("valid_cm valid_nr missing_cause wrong_attempt wrong_actor wrong_owner wrong_parent wrong_org pending_witness "+
		"unrelated_root unreferenced v1_cause_forbidden"))

	// user_delete_header_postgres_test.go
	add("TestPostgresUserDeleteHeaderRejectRollsBackBusiness", names("user_role organization_role"))
	add("TestPostgresUserDeleteHeaderValidNullability", names("user/unknown user/NONE user/ORG_ADMIN user/ORG_MEMBER admin/unknown admin/NONE admin/ORG_ADMIN admin/ORG_MEMBER "+
		"unknown/unknown unknown/NONE unknown/ORG_ADMIN unknown/ORG_MEMBER missing_assignment normal default self_delete "+
		"failure_empty_before"))

	// user_override_delete_audit_postgres_test.go
	add("TestPostgresUODeleteClosedProjectionAndBudgets", names("unknown_before no_before wrong_root wrong_operation wrong_parent wrong_org unknown_actor foreign_pa false_effect "+
		"missing_users row_overflow float infinity oversize"))
	add("TestPostgresUODeleteSchemaReplayAndAtomicity", names("300 301"))
}
