//go:build unix

package main

// These suites bind the full top-level tests. Some of their cases derive
// subtest names at runtime, so receipts also require every observed
// descendant to complete successfully.
func init() {
	suites["legacy-app"] = suiteSpec{target: "./app", variableSubtests: true, tests: map[string][]string{
		"TestCalendarProductPolicyBeforePostgresLocks":                   nil,
		"TestCalendarProductPolicyCleanupCascades":                       nil,
		"TestCalendarProductPolicyConfigPersistence":                     nil,
		"TestCalendarProductPolicyHistoricalSurfaces":                    nil,
		"TestLabelProductPolicyConfigPersistence":                        nil,
		"TestLabelProductPolicyDormantRowsAndCreateMatrix":               nil,
		"TestLabelProductPolicySearchAndPostgresLocks":                   nil,
		"TestLegacyGraphQLHTTPRetirement":                                nil,
		"TestLegacyGraphQLStorePostgreSQL":                               nil,
		"TestLegacyRetirementPreservesIntegrationAndSystem":              nil,
		"TestUniversalIntegrationKeyRetiredIngress":                      nil,
		"TestSendSignalOrganizationBeforePostgresSideEffectLocks":        nil,
		"TestSendSignalOrganizationCanonicalMigrationPrecondition":       nil,
		"TestSendSignalOrganizationHumanRuntime":                         nil,
		"TestSendSignalOrganizationMissingAuthorityRuntime":              nil,
		"TestSendSignalOrganizationRequestBoundAndNonHumanCompatibility": nil,
	}}
	suites["executioncontext"] = suiteSpec{target: "./executioncontext", variableSubtests: true, tests: map[string][]string{
		"TestPostgresHumanExecutionContextSingleStatementLinearization": nil,
	}}
	// These packages also contain older independently selectable cases.
	// Confirm requested top-level names using Go's test listing before initdb.
	suites["legacy-migration"] = suiteSpec{target: "./migrate", variableSubtests: true, listTests: true}
	suites["legacy-smoke"] = suiteSpec{target: "./test/smoke", variableSubtests: true, listTests: true}
	suites["organization"] = suiteSpec{target: "./organization", variableSubtests: true, tests: map[string][]string{
		"TestPostgresConcurrentCorporateMappingKeyCreate":                             nil,
		"TestPostgresCreateNormalIsAtomicAndUnique":                                   nil,
		"TestPostgresNormalOrganizationTouchCannotBeShadowed":                         nil,
		"TestPostgresOrganizationTriggerMetadata":                                     nil,
		"TestPostgresRelationalAndImmutableInvariants":                                nil,
		"TestPostgresStoreErrorMappingUsesExactConstraintIdentity":                    nil,
		"TestPostgresStorePersistence":                                                nil,
		"TestPostgresUserAssignmentTriggerCannotBeShadowed":                           nil,
		"TestPostgresUserAssignmentStorePersistenceAndNoAutomaticAssignment":          nil,
		"TestPostgresUserAssignmentEvaluationRepresentability":                        nil,
		"TestPostgresUserAssignmentDatabaseTruthTable":                                nil,
		"TestPostgresUserAssignmentConcurrentCreate":                                  nil,
		"TestPostgresOrganizationAssignmentResolverDeterministicMappingAndNoMutation": nil,
	}}
	suites["rotation-manager"] = suiteSpec{target: "./engine/rotationmanager", variableSubtests: true, tests: map[string][]string{
		"TestPostgresDeletionEnforcementRotationManager": nil,
	}}
	suites["status-manager"] = suiteSpec{target: "./engine/statusmgr", variableSubtests: true, tests: map[string][]string{
		"TestPostgresStatusMgrLockTimeoutRetry":    nil,
		"TestPostgresStatusMgrLockedRow":           nil,
		"TestPostgresWithTxSharedLockTimeoutRetry": nil,
	}}
	suites["graphql-audit"] = suiteSpec{target: "./graphql2/graphqlapp", variableSubtests: true, tests: map[string][]string{
		"TestD09C5LegacyPostgresCompatibility":    nil,
		"TestD09C6LegacyPostgresCompatibility":    nil,
		"TestPostgresSRFailureBatch350":           nil,
		"TestPostgresSRSharedJSONBBudgetRollback": nil,
		"TestPostgresUOFailureBatch400":           nil,
		"TestPostgresUserDeleteFailure500":        nil,
		"TestPostgresUserDeleteFailureDeadline":   nil,
	}}
	suites["schedule-target-native"] = suiteSpec{target: "./test/smoke", variableSubtests: true, tests: map[string][]string{
		"TestScheduleTargetUpdateNativeAuditFailureRollbackAndCreation": nil,
		"TestScheduleTargetUpdateNativeHTTPRoles":                       nil,
		"TestScheduleTargetUpdateNativeReceiptScopeAndZero":             nil,
		"TestScheduleTargetUpdateNativeRuleMatrix":                      nil,
	}}
}
