//go:build unix

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPackageManifests(t *testing.T) {
	const provider = "TestHarnessProviderDiagnostics"
	_, pattern, expected, err := resolveSelection("harness", provider)
	require.NoError(t, err)
	require.Contains(t, expected, provider+"/sink-evidence")
	filter, pkg := suites["harness"].listing(pattern, expected)
	require.Equal(t, "^Test", filter)
	require.Contains(t, pkg, "TestHarnessPGAdmission")
	require.NotContains(t, pkg, provider+"/sink-evidence")

	target, pattern, expected, err := resolveSelection("usersessioncompat", "all")
	require.NoError(t, err)
	require.Equal(t, "./test/usersessioncompat", target)
	_, pkg = suites["usersessioncompat"].listing(pattern, expected)
	require.Len(t, pkg, 6)
	require.Len(t, expected, 6+35)
	for _, name := range pkg {
		_, exact, _, err := resolveSelection("usersessioncompat", name)
		require.NoError(t, err)
		require.Equal(t, "^("+name+")$", exact)
	}
	for _, name := range []string{provider, pkg[0] + "/header", "^TestUserSessionCompat.*$", "^(" + pkg[0] + "|" + pkg[0] + ")$"} {
		_, _, _, err := resolveSelection("usersessioncompat", name)
		require.Error(t, err)
	}
}

func TestDescendantLifecycle(t *testing.T) {
	const top = "TestParent"
	const child = top + "/child"
	event := func(action, name string) string {
		raw, err := json.Marshal(testEvent{Action: action, Package: "pkg", Test: name})
		require.NoError(t, err)
		return string(raw) + "\n"
	}
	run, pass := event("run", top), event("pass", top)
	start, end := event("run", child), event("pass", child)
	for _, tc := range []struct {
		name, stream, result string
		valid                bool
	}{
		{"complete", run + start + end + pass, "PASS", true},
		{"blocked", run + event("fail", top), "NOT RUN", false},
		{"explicit-skip", run + start + event("skip", child) + pass, "SKIP", false},
		{"missing", run + pass, "NOT RUN", false},
		{"paused", run + start + event("pause", child) + pass, "INCOMPLETE", false},
		{"duplicate", run + start + end + start + end + pass, "PASS", false},
		{"early", start + end + run + pass, "PASS", false},
		{"late", run + start + pass + end, "PASS", false},
		{"extra", run + start + end + event("run", child+"/other") + event("pass", child+"/other") + pass, "PASS", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := receipt{ExpectedTests: []string{top, child}, TestEvents: map[string]string{top: "NOT RUN", child: "NOT RUN"}, PackageResult: "NOT RUN"}
			err := parseTestResults([]byte(event("start", "")+tc.stream+event("pass", "")), "pkg", &r)
			require.Equal(t, tc.valid, err == nil)
			require.Equal(t, tc.result, r.TestEvents[child])
		})
	}
}

func TestReceiptReconciliation(t *testing.T) {
	const top = "TestHarnessProviderDiagnostics"
	const sink = top + "/sink-evidence"
	for _, tc := range []struct {
		name               string
		change             func(*receipt)
		execution, cleanup string
	}{
		{"complete", func(*receipt) {}, "PASS", "PASS"},
		{"missing-sink", func(r *receipt) { delete(r.TestEvents, sink) }, "FAIL", "PASS"},
		{"missing-manifest-entry", func(r *receipt) { r.ExpectedTests = r.ExpectedTests[1:] }, "FAIL", "PASS"},
		{"unexpected", func(r *receipt) { r.TestEvents[top+"/other"] = "PASS" }, "FAIL", "PASS"},
		{"command-mismatch", func(r *receipt) { r.TestCommand[len(r.TestCommand)-1] = "./migrate" }, "FAIL", "PASS"},
		{"missing-package", func(r *receipt) { r.PackageResult = "NOT RUN" }, "FAIL", "PASS"},
		{"missing-exit", func(r *receipt) { r.TestExitCode = nil }, "FAIL", "PASS"},
		{"abnormal-exit", func(r *receipt) { r.TestExitCode = new(7) }, "FAIL", "PASS"},
		{"skip", func(r *receipt) { r.TestEvents[sink] = "SKIP" }, "FAIL", "PASS"},
		{"missing-inventory", func(r *receipt) { r.DatabaseCheck = false }, "PASS", "FAIL"},
		{"missing-identity", func(r *receipt) { r.SystemID = "" }, "FAIL", "PASS"},
		{"missing-marker", func(r *receipt) { r.ClusterMarker = "" }, "FAIL", "PASS"},
		{"missing-setup", func(r *receipt) { delete(r.Processes, "pg_controldata") }, "FAIL", "PASS"},
		{"server-exit", func(r *receipt) {
			p := r.Processes["postgres"]
			p.ExitCode = new(1)
			r.Processes["postgres"] = p
		}, "PASS", "FAIL"},
		{"failed-reap", func(r *receipt) {
			p := r.Processes["postgres"]
			p.GroupGone = false
			r.Processes["postgres"] = p
		}, "PASS", "FAIL"},
		{"failed-stop", func(r *receipt) { r.ClusterStopped = false }, "PASS", "FAIL"},
		{"both", func(r *receipt) { r.WorkRemoved = false; r.TestEvents[sink] = "FAIL" }, "FAIL", "FAIL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := resultFixture(t, "harness", top)
			r.PackageResult = "PASS"
			for _, name := range r.ExpectedTests {
				r.TestEvents[name] = "PASS"
			}
			tc.change(&r)
			file := filepath.Join(t.TempDir(), "receipt.json")
			err := finalizeReceipt(&r, nil, func(r *receipt) error { return writeReceipt(file, r) })
			want := tc.execution == "PASS" && tc.cleanup == "PASS"
			require.Equal(t, want, err == nil)
			raw, err := os.ReadFile(file)
			require.NoError(t, err)
			var saved receipt
			require.NoError(t, json.Unmarshal(raw, &saved))
			require.Equal(t, want, saved.Status == "PASS")
			require.Equal(t, tc.execution, saved.Execution)
			require.Equal(t, tc.cleanup, saved.Cleanup)
			require.Equal(t, 1, saved.TopLevel["PASS"])
			require.Equal(t, r.TestEvents, saved.TestEvents)
		})
	}
}

// Supply valid non-parser facts, so tests exercise the real publication gate.
func resultFixture(t *testing.T, suite, selection string) receipt {
	t.Helper()
	target, pattern, expected, err := resolveSelection(suite, selection)
	require.NoError(t, err)
	ok := processReceipt{Started: true, ExitCode: new(0), GroupGone: true, OutputComplete: true}
	r := receipt{
		Suite: suite, Selection: selection, Timeout: "1m0s",
		ExpectedTests: expected, TestCommand: testCommand(target, pattern, "1m0s", false),
		TestEvents: map[string]string{}, PackageResult: "NOT RUN",
		IdentityMatched: true, SocketOnly: true, TestsStarted: true,
		PostgreSQLVersion: postgresVersion, MailpitVersion: "fixture",
		SystemID: "123", ClusterMarker: "pgtest_0123456789abcdef0123456789abcdef",
		Processes:    map[string]processReceipt{"postgres": ok},
		TestExitCode: new(0), TestProcessesGone: true, ClusterStopped: true, SocketRemoved: true,
		DatabaseCheck: true, InitialDatabases: []string{"postgres", "template0", "template1"}, FinalDatabases: []string{"postgres", "template0", "template1"},
		runTimes:    runTimes{Admitted: 1, GoStart: 2, GoEnd: 4, Inventoried: 5, Stopped: 6, Released: 7},
		WorkRemoved: true,
	}
	r.WorkDirectory = filepath.Join(os.TempDir(), "pgtest-123")
	r.Socket = filepath.Join(r.WorkDirectory, "s", ".s.PGSQL.5432")
	for _, tool := range requiredTools {
		r.Processes[tool] = ok
	}
	for _, name := range expected {
		r.TestEvents[name] = "NOT RUN"
	}
	return r
}

func TestDiscoveryPreservesExactSubtests(t *testing.T) {
	const top = "TestHumanSessionLifecycleCompetition"
	for _, child := range []string{"", "user_cascade", "extra"} {
		t.Run("last-"+child, func(t *testing.T) {
			r := resultFixture(t, "legacy-smoke", "^("+top+"|TestPersonalGraphQLKeyAuthority)$")
			require.Contains(t, r.ExpectedTests, top+"/user_cascade")
			var raw strings.Builder
			enc := json.NewEncoder(&raw)
			event := func(action, name string) {
				require.NoError(t, enc.Encode(testEvent{Action: action, Test: name, Package: "pkg"}))
			}
			event("start", "")
			event("run", "TestPersonalGraphQLKeyAuthority")
			event("run", "TestPersonalGraphQLKeyAuthority/revoke_audit")
			event("pass", "TestPersonalGraphQLKeyAuthority/revoke_audit")
			event("pass", "TestPersonalGraphQLKeyAuthority")
			event("run", top)
			for _, name := range suites["human-session-lifecycle"].tests[top] {
				if name == "user_cascade" && child == "" {
					continue
				}
				event("run", top+"/"+name)
				event("pass", top+"/"+name)
			}
			if child == "extra" {
				event("run", top+"/extra")
				event("pass", top+"/extra")
			}
			event("pass", top)
			event("pass", "")
			err := parseTestResults([]byte(raw.String()), "pkg", &r)
			require.Equal(t, child == "user_cascade", err == nil)
			require.Equal(t, child == "user_cascade", r.reconcile() == nil)
			require.Equal(t, "PASS", r.TestEvents["TestPersonalGraphQLKeyAuthority/revoke_audit"])
			if child == "" {
				require.Equal(t, "NOT RUN", r.TestEvents[top+"/user_cascade"])
			}
			if child == "extra" {
				require.Contains(t, r.UnexpectedTests, top+"/extra")
			}
		})
	}
}
