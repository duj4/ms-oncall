//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func eventsFor(t *testing.T, suite string, actions ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, line := range actions {
		action, name, _ := strings.Cut(line, " ")
		require.NoError(t, json.NewEncoder(&b).Encode(testEvent{Action: action, Package: packageID(suite), Test: name}))
	}
	return b.Bytes()
}

func TestScenarioObligations(t *testing.T) {
	const suite = "legacy-smoke"
	const top = "TestCMNROwnershipStore"
	const group = top + "/ORG_ADMIN/cross_org_false"
	const branch = group + "/CM/explicit_tx_false"
	const leaf = branch + "/mixed"
	spec := suites[suite]
	require.Equal(t, top, spec.parent(group))
	require.Equal(t, group, spec.parent(branch))
	require.Equal(t, branch, spec.parent(leaf))
	for _, omit := range []string{"", leaf, branch, group, top + "/"} {
		r := resultFixture(t, suite, top)
		require.Len(t, r.ExpectedTests, 277)
		var actions = []string{"start"}
		var visit func(string)
		visit = func(node string) {
			actions = append(actions, "run "+node)
			for _, name := range r.ExpectedTests {
				if spec.parent(name) == node && name != omit && omit != top+"/" {
					visit(name)
				}
			}
			actions = append(actions, "pass "+node)
		}
		visit(top)
		actions = append(actions, "pass")
		err := parseTestResults(eventsFor(t, suite, actions...), packageID(suite), &r)
		require.Equal(t, "PASS", r.TestEvents[top])
		if omit == "" {
			require.NoError(t, err)
			require.NoError(t, r.reconcile())
		} else {
			require.Error(t, err)
			require.Error(t, r.reconcile())
			require.Equal(t, "NOT RUN", r.TestEvents[leaf])
		}
	}
	// A run with a literal slash needs no ORG_ADMIN event, but its actual
	// transaction child may not run after its own scenario has completed.
	raw := eventsFor(t, suite, "start", "run "+top, "run "+group, "pass "+group, "run "+branch, "pass "+branch, "pass "+top, "pass")
	r := receipt{Suite: suite, PackageResult: "NOT RUN", TestEvents: map[string]string{}}
	require.Error(t, parsePackage(raw, packageID(suite), &r, true))
	for _, top := range []string{"TestPersonalKeyExpiryAdmissionChanges", "TestServiceIntegrationKeyLifecycleHTTP", "TestGAlertConcurrentNotificationResponse", "TestDedupNotifications"} {
		r := resultFixture(t, suite, top)
		require.Error(t, parseTestResults(eventsFor(t, suite, "start", "run "+top, "pass "+top, "pass"), packageID(suite), &r))
		require.True(t, r.invalidStream)
	}
}

// Ordinary Go misses entire trees or skips at an outer table level.
// Protect private-only branches even when the parent reports PASS.
func TestPrivateScenarioTrees(t *testing.T) {
	for suite, names := range map[string][]string{
		"legacy-smoke":     {"TestD02S2Fix1UserIsolation", "TestCMNROwnershipConcurrent", "TestIntegrationKeySecurityProjection", "TestGraphQLRootOrganizationOwnershipFailsClosed", "TestSRB1Roles", "TestEPB1UserRelationships", "TestCMNRPlatformAdminStore"},
		"legacy-migration": {"TestPostgresDeletionEnforcementServiceAuthorization", "TestPostgresDeletionEnforcementCMAuthorization", "TestPostgresDeletionEnforcementNRAuthorization"},
	} {
		for _, top := range names {
			r := resultFixture(t, suite, top)
			err := parseTestResults(eventsFor(t, suite, "start", "run "+top, "pass "+top, "pass"), packageID(suite), &r)
			require.Error(t, err, top)
			require.Error(t, r.reconcile(), top)
		}
	}
}

func TestOrdinaryEventValidation(t *testing.T) {
	const suite = "legacy-smoke"
	const name = "TestParent"
	const child = name + "/literal/slash"
	for _, tc := range []struct {
		name  string
		sub   []string
		valid bool
	}{
		{"complete", []string{"run " + child, "skip " + child}, true},
		{"duplicate-skip", []string{"run " + child, "skip " + child, "skip " + child}, false},
		{"conflict", []string{"run " + child, "skip " + child, "pass " + child}, false},
		{"missing-start", []string{"skip " + child}, false},
		{"missing-terminal", []string{"run " + child}, false},
		{"missing-resume", []string{"run " + child, "pause " + child, "pass " + child}, false},
		{"child-fail", []string{"run " + child, "fail " + child}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actions := append([]string{"start", "run " + name}, tc.sub...)
			raw := eventsFor(t, suite, append(actions, "pass "+name, "pass")...)
			r := receipt{Suite: suite, PackageResult: "NOT RUN", TestEvents: map[string]string{}}
			require.Equal(t, tc.valid, parsePackage(raw, packageID(suite), &r, true) == nil)
		})
	}
}

func TestCoverageComparison(t *testing.T) {
	for _, change := range []string{"none", "missing", "duplicate", "exit", "identity", "unexpected", "different-events", "repeated-skip", "truncated", "invalid-receipt", "tool", "selection", "status", "digest", "cleanup", "ordinary-only", "private-skip"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name string, data []byte) { require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0600)) }
			plan := coveragePlan{Mailpit: "fixture", Tests: map[string][]string{}}
			const hash = "test-plan"
			var ordinary []byte
			for _, suite := range coverageSuites {
				plan.Tests[suite] = []string{"TestTop"}
				stream := []string{"start", "run TestTop", "run TestTop/a/b", "skip TestTop/a/b"}
				if change == "repeated-skip" {
					stream = append(stream, "skip TestTop/a/b")
				}
				ordinary = append(ordinary, eventsFor(t, suite, append(stream, "pass TestTop", "pass")...)...)
				raw := eventsFor(t, suite, "start", "run TestTop", "run TestTop/a/b", "pass TestTop/a/b", "pass TestTop", "pass")
				r := resultFixture(t, suite, "TestTop")
				if suite == "legacy-smoke" {
					r.ClusterMarker = "pgtest_123456789abcdef0123456789abcdef0"
					if change == "missing" {
						continue
					}
					if change == "ordinary-only" {
						raw = eventsFor(t, suite, "start", "run TestTop", "pass TestTop", "pass")
					}
					if change == "private-skip" {
						raw = eventsFor(t, suite, "start", "run TestTop", "run TestTop/a/b", "skip TestTop/a/b", "pass TestTop", "pass")
					}
				}
				r.Plan = hash
				r.EventsDigest, _ = eventDigest(raw)
				err := parseTestResults(raw, packageID(suite), &r)
				exit := "0\n"
				if finalizeReceipt(&r, err, func(*receipt) error { return nil }) != nil {
					exit = "1\n"
				}
				if suite == "legacy-smoke" {
					switch change {
					case "exit":
						exit = "1\n"
					case "identity":
						r.Plan = "stale"
					case "unexpected":
						plan.Tests[suite] = []string{"TestOther"}
					case "different-events":
						raw = eventsFor(t, suite, "start", "run TestOther", "pass TestOther", "pass")
					case "truncated":
						raw = raw[:len(raw)-1]
					case "tool":
						r.MailpitVersion = "other"
					case "selection":
						r.Selection = "TestOther"
					case "status":
						r.Status = "FAIL"
					case "digest":
						r.EventsDigest = "different"
					case "cleanup":
						r.DatabaseCheck = false
					}
				}
				b, err := json.Marshal(r)
				require.NoError(t, err)
				if change == "invalid-receipt" {
					b = append([]byte("{\"race\":false,"), b[1:]...)
				}
				write(suite+".json", append(b, '\n'))
				write(suite+".log", raw)
				write(suite+".exit", []byte(exit))
				if change == "duplicate" && suite == "legacy-smoke" {
					write("second.json", append(b, '\n'))
					write("second.log", raw)
					write("second.exit", []byte(exit))
				}
			}
			write("ordinary.exit", []byte("0\n"))
			write("ordinary.log", ordinary)
			plan.Ordinary, _ = eventDigest(ordinary)
			got, err := compareCoverage(dir, plan, hash)
			if change != "none" && change != "private-skip" {
				require.Error(t, err)
				require.Empty(t, got.Rows)
				return
			}
			require.NoError(t, err)
			require.Len(t, got.Rows, 2)
			for _, row := range got.Rows {
				require.Equal(t, 1, row.SkippedDescendants)
				if change == "private-skip" && strings.Contains(row.Test, "/test/smoke/") {
					require.Equal(t, 1, row.PrivateSkipped)
					require.Equal(t, "FAIL", row.Receipt)
				} else {
					require.Equal(t, "PASS", row.Receipt)
				}
			}
		})
	}
}
