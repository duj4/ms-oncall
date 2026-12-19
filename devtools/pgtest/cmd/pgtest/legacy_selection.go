//go:build unix

package main

import "slices"

// Package discovery extends the top-level inventory. Known tests retain
// their exact manifest, including the ones with no subtests.
func discoveredSuite(target string) suiteSpec {
	known := make(map[string][]string)
	for _, spec := range suites {
		if spec.target != target || spec.variableSubtests {
			continue
		}
		for name, children := range spec.tests {
			if prior, exists := known[name]; exists && !slices.Equal(prior, children) {
				panic("conflicting pgtest manifests for " + name)
			}
			known[name] = children
		}
	}
	spec := suiteSpec{target: target, tests: known, listTests: true, parents: make(map[string]string)}
	switch target {
	case "./test/smoke":
		spec.requireSmokeCases()
		spec.requireSmokeTables()
		spec.requirePrivacy()
		spec.requirePagination()
		spec.requireCampaign()
	case "./migrate":
		spec.requireMigrationCases()
		spec.requireMigrationTables()
		spec.requireHeaders()
	}
	return spec
}

// These suites bind the full top-level tests. Some of their cases derive
// subtest names at runtime, so receipts also require every observed
// descendant to complete successfully.
func init() {
	suites["legacy-app"] = suiteSpec{target: "./app", variableSubtests: true, tests: map[string][]string{
		"TestMigrationStartup":                              nil,
		"TestDatabaseAdmission":                             nil,
		"TestDatabaseRetirementBrowser":                     nil,
		"TestCalendarProductPolicyBeforePostgresLocks":      nil,
		"TestCalendarProductPolicyCleanupCascades":          nil,
		"TestCalendarProductPolicyConfigPersistence":        nil,
		"TestCalendarProductPolicyHistoricalSurfaces":       nil,
		"TestLabelProductPolicyConfigPersistence":           nil,
		"TestLabelProductPolicyDormantRowsAndCreateMatrix":  nil,
		"TestLabelProductPolicySearchAndPostgresLocks":      nil,
		"TestLegacyGraphQLHTTPRetirement":                   nil,
		"TestLegacyGraphQLStorePostgreSQL":                  nil,
		"TestLegacyRetirementPreservesIntegrationAndSystem": nil,
		"TestSlackSignalRuntimeRetirement":                  nil,
		"TestSlackSignalBrowserRetirement":                  nil,
		"TestUniversalIntegrationKeyRetiredIngress":         nil,
	}}
	suites["executioncontext"] = suiteSpec{target: "./executioncontext", variableSubtests: true, tests: map[string][]string{
		"TestPostgresHumanExecutionContextSingleStatementLinearization": nil,
	}}
	// These packages also contain older independently selectable cases.
	// Confirm requested top-level names using Go's test listing before initdb.
	suites["legacy-migration"] = discoveredSuite("./migrate")
	suites["legacy-smoke"] = discoveredSuite("./test/smoke")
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

	// The shorter entry point uses the same contract as package discovery.
	native := suites["schedule-target-native"]
	smoke := suites["legacy-smoke"]
	for top := range native.tests {
		native.tests[top] = smoke.tests[top]
	}
	native.parents = smoke.parents
	native.variableSubtests = false
	suites["schedule-target-native"] = native
}
