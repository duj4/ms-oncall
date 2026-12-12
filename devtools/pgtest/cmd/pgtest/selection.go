//go:build unix

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type suiteSpec struct {
	target           string
	tests            map[string][]string
	variableSubtests bool
	listTests        bool
	wholePackage     bool
}

func (s suiteSpec) allowsDynamicChildren(top string) bool {
	_, fixed := s.tests[top]
	return s.variableSubtests && (!s.listTests || !fixed)
}

// Each entry specifies a reviewed top-level test and its exact subtests.
// Extend this list when a test is reviewed for the strict runner.
var suites = map[string]suiteSpec{
	"personal-key-expiry": {target: "./test/smoke", tests: map[string][]string{
		"TestPersonalKeyExpiryMigration":        nil,
		"TestPersonalKeyExpiryDelivery":         nil,
		"TestPersonalKeyExpiryAdmissionChanges": nil,
		"TestPersonalKeyExpiryRetries":          nil,
	}},
	"personal-graphql-api-key": {target: "./test/smoke", tests: map[string][]string{
		"TestPersonalGraphQLKeyMigration":   nil,
		"TestPersonalGraphQLKeyLifecycle":   nil,
		"TestPersonalGraphQLKeyAuthority":   nil,
		"TestPersonalGraphQLKeyCompetition": nil,
	}},
	"smoke": {target: "./test/smoke", tests: map[string][]string{
		"TestAlertMetadata":                          nil,
		"TestGraphQLAlert":                           nil,
		"TestGraphQLAlertOrganizationCreateAndDedup": nil,
		"TestGraphQLScheduleFavorites":               nil,
		"TestMigrations":                             nil, // bounded private branch
		"TestWebhookDurableRetryAfterRestart":        nil,
	}},
	"rotation-temporary-schedule": {target: "./test/smoke", tests: map[string][]string{
		"TestDeleteRotation": nil,
		"TestEPUpdateDeleteAuditActionSetsPostgres": {
			"audit_failure", "duplicate_new", "duplicate_retained", "empty", "invalid_target", "nil",
			"remove_multiple", "remove_one", "reorder", "retain_add_remove", "same",
		},
		"TestEPUpdateDeleteAuditStepSetsPostgres": {
			"audit_failure", "empty", "invalid_owner", "nil", "remove_multiple", "remove_one", "reorder", "same",
		},
		"TestGraphQLUpdateRotation":                               nil,
		"TestRotationUpdateAuditAllFieldsAndParticipantEffects":   nil,
		"TestRotationUpdateAuditHistoricalForeignUserAndTransfer": nil,
		"TestRotationUpdateAuditIntermediateWriteFailure":         nil,
		"TestRotationUpdateAuditSignedSourcePrivacy":              nil,
		"TestRotationUpdateAuditVisibilityAndLocks":               nil,
		"TestSRB2RotationLists":                                   nil,
		"TestSRB2TemporarySchedules":                              nil,
		"TestSRDeleteAuditDetailedEffectsHTTP":                    {"rotation", "schedule"},
		"TestSRDeleteAuditForeignActions": {
			"rotation/pa=false", "rotation/pa=true", "schedule/pa=false", "schedule/pa=true",
		},
		"TestSRDeleteAuditRollbackAndProjection": {
			"absent_data", "append", "deferred_commit", "empty_data", "invalid_json", "later_service",
			"nested_overflow", "receipt_suppressed", "root_delete", "surviving_child", "unknown_json",
		},
		"TestScheduleTargetUpdateBusinessRollback": {"audit_write_failure", "stale_confirmation"},
		"TestScheduleTargetUpdateBusinessRuleMatrix": {
			"rotation/add_only", "rotation/clear", "rotation/created_at_tie_id_order",
			"rotation/delete_multiple", "rotation/delete_one_input_ids_ignored", "rotation/nil_empty_noop",
			"rotation/nil_existing_legacy_clear", "rotation/same", "rotation/same_count_time_changed",
			"user/add_only", "user/clear", "user/created_at_tie_id_order",
			"user/delete_multiple", "user/delete_one_input_ids_ignored", "user/nil_empty_noop",
			"user/nil_existing_legacy_clear", "user/same", "user/same_count_time_changed",
		},
		"TestSignedRotationPreviewHistoricalRosterValidation": nil,
		"TestSignedTemporaryScheduleConfiguration":            nil,
		"TestSignedTemporaryScheduleHistoricalCleanup":        nil,
	}},
	"s2-relations-transactions": {target: "./test/smoke", tests: map[string][]string{
		"TestS2HistoricalActionCleanup":     {"rotation", "schedule", "user"},
		"TestS2HistoricalOverrideCleanup":   {"foreign_add", "unassigned_remove"},
		"TestS2OnCallRuleRelationships":     nil,
		"TestS2OverrideUpdateAtomicity":     nil,
		"TestS2RelationshipAfterLockWait":   {"admitted_schedule_actor", "override_update", "schedule_rule", "step_action"},
		"TestS2ScheduleTargetRelationships": {"rotation", "user"},
		"TestUODeleteAuditSignedHTTPBefore": nil,
		"TestUODeleteAuditHTTPRolesAndCompleteSet": {
			"default_pa", "foreign_admin", "foreign_member", "foreign_pa", "home_pa", "member",
			"missing", "org_admin", "partial_foreign",
		},
	}},
	"s3-internal-background": {target: "./test/smoke", tests: map[string][]string{
		"TestHumanAuthoritySystemAndIntegrationCompatibility": nil,
		"TestS3ScheduleRotationRuntime":                       nil,
		"TestS3ScheduleRosterAfterRuleCleanup":                nil,
		"TestS3ScheduleRosterAtOverrideHandoff":               nil,
		"TestS3QueuedScheduleCurrentRoster":                   {"affiliation", "rotation"},
		"TestS3EscalationMixedQueue":                          nil,
		"TestS3EscalationActionDomains":                       {"malformed-schedule", "rotation", "schedule", "schedule-rotation"},
		"TestS3EscalationChannelDomains":                      {"deleted", "initial", "normal"},
		"TestS3EscalationQueuedChannel":                       {"alert", "bundle"},
		"TestS3PlatformConfigReload":                          nil,
		"TestS3ServiceOnCallAuthority":                        nil,
		"TestStaffingAlternateScheduleSources": {
			"override-add", "override-remove", "replace-foreign", "replace-from-foreign",
			"replace-nonmatch", "rule", "temporary",
		},
		"TestStaffingCycleCreationBranches":       {"deleted", "initial", "normal"},
		"TestStaffingNoRecipientAndChannel":       {"false", "true"},
		"TestStaffingScheduleNotificationChannel": nil,
	}},
	"human-session-lifecycle": {target: "./test/smoke", tests: map[string][]string{
		"TestHumanSessionLifecycleMigration":                     nil,
		"TestHumanSessionLifecycleHTTP":                          {"clock_boundaries", "rotation_and_absolute", "legacy_transition", "protected_routes"},
		"TestHumanSessionLifecycleCompetition":                   {"multi_instance_response_order", "waited_expiry_cleanup", "logout", "self_revoke", "end_other", "platform_revoke", "user_cascade"},
		"TestHumanSessionLifecycleCommitFailures":                nil,
		"TestUserSessionAuditRecreationAndNonCredentialIdentity": nil,
		"TestAuthSubjectDeleteSystemRealBigintAndRollback":       nil,
		"TestHumanAuthoritySystemAndIntegrationCompatibility":    nil,
	}},
	"service-integration-key-lifecycle": {target: "./test/smoke", tests: map[string][]string{
		"TestServiceIntegrationKeyMigration":                   nil,
		"TestServiceIntegrationKeyLifecycleHTTP":               nil,
		"TestServiceIntegrationKeyLifecycleSMTP":               nil,
		"TestIntegrationKeyDeleteAuditHTTPIdentity":            {"org_admin", "platform_admin", "multiple_orgs", "default_pa"},
		"TestUniversalIntegrationKeyRetired":                   nil,
		"TestSMTPLifecycleOrdinaryACK":                         nil,
		"TestGraphQLIntegrationKeyOrganizationMaterialization": nil,
	}},
	"service-integration-key-expiry": {target: "./test/smoke", tests: map[string][]string{
		"TestServiceIntegrationKeyMigration":        nil,
		"TestServiceIntegrationKeyExpiryMigration":  nil,
		"TestServiceIntegrationKeyExpiryDelivery":   nil,
		"TestSMTPLifecycleOrdinaryACK":              nil,
		"TestServiceIntegrationKeyLifecycleHTTP":    nil,
		"TestIntegrationKeyDeleteAuditHTTPIdentity": {"org_admin", "platform_admin", "multiple_orgs", "default_pa"},
	}},
	"usersessioncompat": {target: "./test/usersessioncompat", wholePackage: true, tests: map[string][]string{
		"TestUserSessionCompatAuditFailureAtomicity": {"header", "detail", "commit", "end_other"},
		"TestUserSessionCompatAuthorityFailClosed":   nil,
		"TestUserSessionCompatMixedAndMalformed": {
			"user", "service", "escalationPolicy", "schedule", "rotation", "contactMethod",
			"notificationRule", "integrationKey", "userOverride", "calendarSubscription", "heartbeatMonitor",
			"malformed-id", "empty-id", "null-id", "missing-variable", "null-selector", "missing-type",
			"unsupported", "unknown-mixed",
		},
		"TestUserSessionCompatNonCredentialIdentityAndDiagnostics": nil,
		"TestUserSessionCompatSignedAuthorityMatrix": {
			"om_om", "oa_oa", "pam_b", "paa_om", "pd0_b", "pd0_pd0", "om_b", "oa_b", "ba_om", "od_b",
			"om_batch_duplicates_missing", "pam_batch_duplicates_missing",
		},
		"TestUserSessionCompatUIContract": nil,
	}},
	"harness": {target: "./test/smoke/harness", wholePackage: true, tests: map[string][]string{
		"TestBackendLogDrainAfterMalformedInput": nil,
		"TestDBCredentialDiagnostics": {
			"PostgreSQL_SQLSTATE",
			"URL_without_credentials",
			"arbitrary_Error_method",
			"cancellation",
			"connection_classification",
			"connection_error_containing_full_DSN",
			"deadline",
			"escaped_password_URL",
			"generic_embedded_credentials",
			"invalid_SQLSTATE",
			"lowercase_SQLSTATE",
			"network_error",
			"sensitive_query_parameters",
			"username_and_metadata_without_password",
			"username_and_password_URL",
			"wrapped_arbitrary_Error_method",
			"wrapped_password",
		},
		"TestDBURLCredentialCompatibility":  nil,
		"TestExpectBackendErrorIsSingleUse": nil,
		"TestFindOpenPorts":                 nil,
		"TestHarnessBoundedCleanup": {
			"active-handler",
			"cleanup-goexit",
			"debug-db",
			"multiple-stalls",
			"panic-with-cleanup-panic",
			"panic-with-write-failure",
		},
		"TestHarnessCloseLifecycle": {
			"diagnostic-close-error",
			"diagnostic-write-failure",
			"goexit",
			"ordinary-failure",
			"panic",
			"panic-with-cleanup-error",
			"shutdown-error",
			"success",
		},
		"TestHarnessCredentialOutput": {
			"close-drop",
			"connect",
			"debug",
			"init",
			"migration",
			"organization",
			"query",
			"rollback",
			"rollback-conndone",
			"rollback-success",
			"rollback-txdone",
			"rollback-wrapped",
			"rollback-wrapped-conndone",
			"rollback-wrapped-txdone",
			"user-organization",
			"watch-error",
			"watch-fatal",
			"watch-ignored",
			"watch-info",
			"watch-invalid-code",
			"watch-invalid-entry",
			"watch-invalid-json",
			"watch-observer",
			"watch-sql",
			"watch-structured",
			"watch-unknown",
			"watch-unknown-fields",
			"watch-unmatched",
		},
		"TestHarnessPGAdmission": {
			"allocate",
			"cleanup",
			"derive",
			"duplicate-target",
			"external-credential-source",
			"external-service-source",
			"external-tls-source",
			"fallback",
			"incident-single-slash",
			"incomplete-identity",
			"inherited-address",
			"inherited-passfile",
			"inherited-password",
			"inherited-service",
			"legacy-single-slash",
			"migrate",
			"missing-identity",
			"missing-mode",
			"missing-url",
			"other-transport",
			"ssl-fallback",
			"unowned",
			"wrong-database",
			"wrong-port",
			"wrong-socket",
			"wrong-user",
		},
		"TestHarnessPGProtectedConsumers": nil,
		"TestHarnessParentWithholdsUnsafeChildOutput": {
			"diagnostic",
			"exit",
			"scan",
		},
		"TestHarnessProviderDiagnostics": {
			"email-match",
			"email-mismatch",
			"graphql-business",
			"graphql-decode",
			"graphql-session",
			"graphql-session-error",
			"graphql-status",
			"graphql-success",
			"graphql-transport",
			"mailpit-no-headers",
			"mailpit-stalled-body",
			"sink-evidence",
			"smtp-error",
			"twilio-sms",
			"twilio-sms-error",
			"twilio-sms-mismatch",
			"twilio-voice",
			"twilio-voice-hangup-timeout",
			"twilio-voice-mismatch",
		},
		"TestHarnessStartupSafety": {
			"construct",
			"migration-lock",
			"restart",
			"startup",
			"twilio-join",
		},
		"TestNewMailpit": {
			"owner",
		},
		"TestNewMailpitForcedCleanup": {
			"owner",
		},
		"TestNewMailpitParallel": {
			"owner",
		},
		"TestNewMailpitStartupFailure":  nil,
		"TestTwilioMockCancelsCallback": nil,
		"TestWatchBackendLogsExpectedStringAndStructuredErrors": {
			"string_with_quotes",
			"structured",
		},
	}},
}

var exactTestName = regexp.MustCompile("^Test[A-Za-z0-9_]+$")

// A suite owning a package must also detect new, unregistered top-level
// tests. Other manifests intentionally select only a subset of a package.
func (spec suiteSpec) listing(pattern string, expected []string) (string, []string) {
	if spec.wholePackage {
		return "^Test", slices.Sorted(maps.Keys(spec.tests))
	}
	var names []string
	for _, name := range expected {
		if !strings.Contains(name, "/") {
			names = append(names, name)
		}
	}
	return pattern, names
}

func resolveSelection(suite, selection string) (target, pattern string, expected []string, err error) {
	spec, ok := suites[suite]
	if !ok {
		return "", "", nil, errors.New("unsupported test suite")
	}
	exact := selection
	if strings.HasPrefix(exact, "^") && strings.HasSuffix(exact, "$") {
		exact = exact[1 : len(exact)-1]
		if strings.HasPrefix(exact, "(") && strings.HasSuffix(exact, ")") {
			exact = exact[1 : len(exact)-1]
		} else if strings.Contains(exact, "|") {
			return "", "", nil, errors.New("anchor the entire list of test names")
		}
	}
	var selected []string
	if selection == "all" {
		if spec.listTests {
			return "", "", nil, errors.New("this suite requires an explicit test selection")
		}
		for name := range spec.tests {
			selected = append(selected, name)
		}
	} else if strings.HasPrefix(selection, "^(") {
		selected = strings.Split(exact, "|")
	} else {
		selected = []string{exact}
	}
	seen := make(map[string]bool, len(selected))
	for _, name := range selected {
		children, supported := spec.tests[name]
		if !exactTestName.MatchString(name) || (!supported && !spec.listTests) || seen[name] {
			return "", "", nil, errors.New("selection must name distinct, supported top-level tests")
		}
		seen[name] = true
		expected = append(expected, name)
		for _, child := range children {
			expected = append(expected, name+"/"+child)
		}
	}
	slices.Sort(selected)
	slices.Sort(expected)
	return spec.target, "^(" + strings.Join(selected, "|") + ")$", expected, nil
}

type testEvent struct {
	Action  string
	Package string
	Test    string
}

// Decode the fields that affect the result before acting on any of them.
func decodeTestEvent(raw []byte) (testEvent, bool) {
	if !utf8.Valid(raw) {
		return testEvent{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return testEvent{}, false
	}

	var action, pkg, test *string
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return testEvent{}, false
		}

		// EqualFold matches encoding/json's case-insensitive field matching,
		// including Unicode characters that fold to ASCII.
		var field **string
		switch {
		case strings.EqualFold(key, "Action"):
			field = &action
		case strings.EqualFold(key, "Package"):
			field = &pkg
		case strings.EqualFold(key, "Test"):
			field = &test
		default:
			var ignored json.RawMessage
			if err := decoder.Decode(&ignored); err != nil {
				return testEvent{}, false
			}
			continue
		}
		if *field != nil {
			return testEvent{}, false
		}
		if err := decoder.Decode(field); err != nil || *field == nil {
			return testEvent{}, false
		}
	}

	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return testEvent{}, false
	}
	if _, err := decoder.Token(); err != io.EOF || action == nil || pkg == nil {
		return testEvent{}, false
	}
	event := testEvent{Action: *action, Package: *pkg}
	if test != nil {
		event.Test = *test
	}
	return event, true
}

type testState uint8

const (
	testNotStarted testState = iota
	testRunning
	testPaused
	testResumed
	testCompleted
)

func parseTestResults(raw []byte, packageName string, report *receipt) error {
	states := make(map[string]testState, len(report.ExpectedTests))
	extra := make(map[string]bool)
	started := false
	var failures []string
	add := func(problem string) {
		if len(failures) < 32 {
			failures = append(failures, problem)
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for line := 1; scanner.Scan(); line++ {
		event, ok := decodeTestEvent(scanner.Bytes())
		if !ok || event.Package != packageName {
			add(fmt.Sprintf("unrecognized test output at line %d", line))
			continue
		}
		if report.PackageResult != "NOT RUN" {
			add(fmt.Sprintf("event after package result at line %d", line))
			continue
		}
		if event.Test == "" {
			switch event.Action {
			case "start":
				if started {
					add("duplicate package start")
				}
				started = true
			case "output":
			case "pass", "fail", "skip":
				report.PackageResult = strings.ToUpper(event.Action)
			default:
				add(fmt.Sprintf("unknown package action at line %d", line))
			}
			continue
		}
		if !started {
			add(fmt.Sprintf("test event before package start at line %d", line))
		}
		_, expected := report.TestEvents[event.Test]
		if !expected && event.Action == "run" {
			top, _, descendant := strings.Cut(event.Test, "/")
			_, selected := report.TestEvents[top]
			if descendant && selected && suites[report.Suite].allowsDynamicChildren(top) &&
				(states[top] == testRunning || states[top] == testResumed) {
				report.TestEvents[event.Test] = "NOT RUN"
				expected = true
			}
		}
		if !expected {
			if !extra[event.Test] && len(report.UnexpectedTests) < 32 {
				report.UnexpectedTests = append(report.UnexpectedTests, event.Test)
			}
			extra[event.Test] = true
			add(fmt.Sprintf("unexpected test at line %d", line))
			if event.Action == "pass" || event.Action == "fail" || event.Action == "skip" {
				if report.UnexpectedResults == nil {
					report.UnexpectedResults = make(map[string]string)
				}
				if len(report.UnexpectedResults) < 32 {
					report.UnexpectedResults[event.Test] = strings.ToUpper(event.Action)
				}
			}
			continue
		}
		state := states[event.Test]
		switch event.Action {
		case "run":
			if state != testNotStarted {
				add(fmt.Sprintf("duplicate test start at line %d", line))
				continue
			}
			if top, child, nested := strings.Cut(event.Test, "/"); nested {
				if child == "" || (states[top] != testRunning && states[top] != testResumed) {
					add(fmt.Sprintf("subtest outside active selection at line %d", line))
				}
			}
			states[event.Test] = testRunning
			report.TestEvents[event.Test] = "INCOMPLETE"
		case "pause":
			if state != testRunning {
				add(fmt.Sprintf("unexpected test pause at line %d", line))
				continue
			}
			states[event.Test] = testPaused
		case "cont":
			if state != testPaused {
				add(fmt.Sprintf("unexpected test resume at line %d", line))
				continue
			}
			// Go permits a single t.Parallel call for each test.
			states[event.Test] = testResumed
		case "pass", "fail", "skip":
			if state != testRunning && state != testResumed {
				add(fmt.Sprintf("unexpected test completion at line %d", line))
				continue
			}
			if top, _, nested := strings.Cut(event.Test, "/"); nested && states[top] != testRunning && states[top] != testResumed {
				add(fmt.Sprintf("subtest completed outside active selection at line %d", line))
			}
			states[event.Test] = testCompleted
			report.TestEvents[event.Test] = strings.ToUpper(event.Action)
		case "output":
			// Output may be interleaved with lifecycle events.
		default:
			add(fmt.Sprintf("unknown test action at line %d", line))
		}
	}
	if scanner.Err() != nil || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		add("incomplete test output")
	}
	if !started || report.PackageResult != "PASS" {
		add("package did not report PASS")
	}
	names := make([]string, 0, len(report.TestEvents))
	for name := range report.TestEvents {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if report.TestEvents[name] != "PASS" {
			add(name + ": " + report.TestEvents[name])
		}
	}
	report.ResultProblems = failures
	if len(failures) != 0 {
		return errors.New("test output did not satisfy the exact selection")
	}
	return nil
}
