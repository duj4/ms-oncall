//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStrictSelection(t *testing.T) {
	target, pattern, expected, err := resolveSelection("smoke", "^(TestMigrations|TestGraphQLAlert)$")
	require.NoError(t, err)
	require.Equal(t, "./test/smoke", target)
	require.Equal(t, "^(TestGraphQLAlert|TestMigrations)$", pattern)
	require.Equal(t, []string{"TestGraphQLAlert", "TestMigrations"}, expected)
	_, _, expected, err = resolveSelection("harness", "TestHarnessStartupSafety")
	require.NoError(t, err)
	require.Contains(t, expected, "TestHarnessStartupSafety/migration-lock")
	for _, selection := range []string{
		"", ".", "^TestGraphQL.*$", "^TestGraphQLAlert|TestMigrations$", "TestMigrations/Down",
		"^(TestMigrations|TestMigrations)$", "^(TestMigrations|TestUnknown)$", "TestUserDeleteAudit",
	} {
		t.Run(firstLabel(selection), func(t *testing.T) {
			_, _, _, err := resolveSelection("smoke", selection)
			require.Error(t, err)
		})
	}
}

func TestS3InternalBackgroundSelection(t *testing.T) {
	const suite = "s3-internal-background"
	target, pattern, expected, err := resolveSelection(suite, "^(TestS3EscalationChannelDomains|TestS3EscalationQueuedChannel)$")
	require.NoError(t, err)
	require.Equal(t, "./test/smoke", target)
	require.Equal(t, "^(TestS3EscalationChannelDomains|TestS3EscalationQueuedChannel)$", pattern)
	require.Equal(t, []string{
		"TestS3EscalationChannelDomains",
		"TestS3EscalationChannelDomains/deleted",
		"TestS3EscalationChannelDomains/initial",
		"TestS3EscalationChannelDomains/normal",
		"TestS3EscalationQueuedChannel",
		"TestS3EscalationQueuedChannel/alert",
		"TestS3EscalationQueuedChannel/bundle",
	}, expected)
	_, _, _, err = resolveSelection(suite, "TestS3EscalationQueuedChannel/bundle")
	require.Error(t, err)
	_, _, _, err = resolveSelection(suite, "^(TestS3EscalationQueuedChannel|TestMigrations)$")
	require.Error(t, err)
	const rosterChecks = "^(TestS3ScheduleRosterAfterRuleCleanup|TestS3ScheduleRosterAtOverrideHandoff)$"
	target, pattern, expected, err = resolveSelection(suite, rosterChecks)
	require.NoError(t, err)
	require.Equal(t, "./test/smoke", target)
	require.Equal(t, rosterChecks, pattern)
	require.Equal(t, []string{"TestS3ScheduleRosterAfterRuleCleanup", "TestS3ScheduleRosterAtOverrideHandoff"}, expected)
}

func TestRotationTemporaryScheduleSelection(t *testing.T) {
	const suite = "rotation-temporary-schedule"
	target, pattern, expected, err := resolveSelection(suite, "all")
	require.NoError(t, err)
	require.Equal(t, "./test/smoke", target)
	require.Len(t, strings.Split(pattern, "|"), 19)
	require.Len(t, expected, 75)

	_, _, expected, err = resolveSelection(suite, "^(TestSRDeleteAuditForeignActions|TestSignedTemporaryScheduleHistoricalCleanup)$")
	require.NoError(t, err)
	require.Equal(t, []string{
		"TestSRDeleteAuditForeignActions",
		"TestSRDeleteAuditForeignActions/rotation/pa=false",
		"TestSRDeleteAuditForeignActions/rotation/pa=true",
		"TestSRDeleteAuditForeignActions/schedule/pa=false",
		"TestSRDeleteAuditForeignActions/schedule/pa=true",
		"TestSignedTemporaryScheduleHistoricalCleanup",
	}, expected)

	_, _, _, err = resolveSelection(suite, "TestSRDeleteAuditForeignActions/rotation")
	require.Error(t, err)
	_, _, _, err = resolveSelection(suite, "^(TestDeleteRotation|TestGraphQLAlert)$")
	require.Error(t, err)

	_, _, expected, err = resolveSelection("smoke", "all")
	require.NoError(t, err)
	require.Equal(t, []string{
		"TestAlertMetadata",
		"TestGraphQLAlert",
		"TestGraphQLAlertOrganizationCreateAndDedup",
		"TestGraphQLScheduleFavorites",
		"TestMigrations",
		"TestWebhookDurableRetryAfterRestart",
	}, expected)
}

func TestS2RelationshipSelection(t *testing.T) {
	const suite = "s2-relations-transactions"
	target, _, expected, err := resolveSelection(suite, "all")
	require.NoError(t, err)
	require.Equal(t, "./test/smoke", target)
	require.Equal(t, []string{
		"TestS2HistoricalActionCleanup",
		"TestS2HistoricalActionCleanup/rotation",
		"TestS2HistoricalActionCleanup/schedule",
		"TestS2HistoricalActionCleanup/user",
		"TestS2HistoricalOverrideCleanup",
		"TestS2HistoricalOverrideCleanup/foreign_add",
		"TestS2HistoricalOverrideCleanup/unassigned_remove",
		"TestS2OnCallRuleRelationships",
		"TestS2OverrideUpdateAtomicity",
		"TestS2RelationshipAfterLockWait",
		"TestS2RelationshipAfterLockWait/admitted_schedule_actor",
		"TestS2RelationshipAfterLockWait/override_update",
		"TestS2RelationshipAfterLockWait/schedule_rule",
		"TestS2RelationshipAfterLockWait/step_action",
		"TestS2ScheduleTargetRelationships",
		"TestS2ScheduleTargetRelationships/rotation",
		"TestS2ScheduleTargetRelationships/user",
		"TestUODeleteAuditHTTPRolesAndCompleteSet",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/default_pa",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/foreign_admin",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/foreign_member",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/foreign_pa",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/home_pa",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/member",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/missing",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/org_admin",
		"TestUODeleteAuditHTTPRolesAndCompleteSet/partial_foreign",
		"TestUODeleteAuditSignedHTTPBefore",
	}, expected)
	_, _, _, err = resolveSelection(suite, "^(TestS2OverrideUpdateAtomicity|TestDeleteRotation)$")
	require.Error(t, err)
	_, _, _, err = resolveSelection(suite, "TestS2RelationshipAfterLockWait/schedule_rule")
	require.Error(t, err)
}

func firstLabel(selection string) string {
	if selection == "" {
		return "empty"
	}
	return selection
}

func TestExactOutputAndReceipt(t *testing.T) {
	makeEvent := func(action, name string) string {
		data, err := json.Marshal(testEvent{Action: action, Package: "fixture", Test: name})
		require.NoError(t, err)
		return string(data) + "\n"
	}
	prefix := makeEvent("start", "") + makeEvent("run", "TestFirst") + makeEvent("pass", "TestFirst")
	first := makeEvent("run", "TestSecond")
	finish := makeEvent("pass", "")
	for _, tc := range []struct {
		name, input, second, packageResult string
		passes                             bool
	}{
		{"all-pass", prefix + first + makeEvent("pass", "TestSecond") + finish, "PASS", "PASS", true},
		{"partial-skip", prefix + first + makeEvent("skip", "TestSecond") + finish, "SKIP", "PASS", false},
		{"missing", prefix + finish, "NOT RUN", "PASS", false},
		{"extra", prefix + first + makeEvent("pass", "TestSecond") + makeEvent("run", "TestExtra") + makeEvent("fail", "TestExtra") + finish, "PASS", "PASS", false},
		{"truncated", prefix + first + `{"Action":"pa`, "NOT RUN", "NOT RUN", false},
		{"unterminated", strings.TrimSuffix(prefix+first+makeEvent("pass", "TestSecond")+finish, "\n"), "PASS", "PASS", false},
		{"nonzero-output", prefix + first + makeEvent("fail", "TestSecond") + makeEvent("fail", ""), "FAIL", "FAIL", false},
		{"duplicate", prefix + first + makeEvent("pass", "TestSecond") + makeEvent("pass", "TestSecond") + finish, "PASS", "PASS", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := receipt{ExpectedTests: []string{"TestFirst", "TestSecond"},
				TestEvents: map[string]string{"TestFirst": "NOT RUN", "TestSecond": "NOT RUN"}, PackageResult: "NOT RUN"}
			err := parseTestResults([]byte(tc.input), "fixture", &report)
			require.Equal(t, tc.passes, err == nil)
			require.Equal(t, "PASS", report.TestEvents["TestFirst"])
			require.Equal(t, tc.second, report.TestEvents["TestSecond"])
			require.Equal(t, tc.packageResult, report.PackageResult)
			if tc.name == "extra" {
				require.Equal(t, map[string]string{"TestExtra": "FAIL"}, report.UnexpectedResults)
			}
			path := filepath.Join(t.TempDir(), "receipt.json")
			finalErr := finalizeReceipt(&report, err, func(report *receipt) error { return writeReceipt(path, report) })
			require.Equal(t, tc.passes, finalErr == nil)
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			var saved receipt
			require.NoError(t, json.Unmarshal(raw, &saved))
			require.Equal(t, report.Status, saved.Status)
			require.Equal(t, report.TestEvents, saved.TestEvents)
		})
	}
}

func TestInvalidResultCannotPublishSuccess(t *testing.T) {
	const pkg = "fixture"
	const test = "TestFirst"
	event := func(action, name string) string {
		return fmt.Sprintf("{\"Action\":%q,\"Package\":%q,\"Test\":%q}\n", action, pkg, name)
	}
	start, finish := event("start", ""), event("pass", "")
	run, pause, cont, pass := event("run", test), event("pause", test), event("cont", test), event("pass", test)

	for _, tc := range []struct {
		name, events string
	}{
		{"pause-before-run", pause + run + pass},
		{"continue-after-completion", run + pass + cont},
		{"conflicting-action", run + `{"Action":"fail","Action":"pass","Package":"fixture","Test":"TestFirst"}` + "\n"},
		{"continue-before-run", cont + run + pass},
		{"continue-while-running", run + cont + pass},
		{"repeated-pause", run + pause + pause + cont + pass},
		{"second-pause-after-resume", run + pause + cont + pause + cont + pass},
		{"completion-while-paused", run + pause + pass},
		{"unfinished-running", run},
		{"unfinished-paused", run + pause},
		{"action-case-variant", run + `{"action":"fail","Action":"pass","Package":"fixture","Test":"TestFirst"}` + "\n"},
		{"action-escaped-key", run + `{"\u0041ction":"fail","Action":"pass","Package":"fixture","Test":"TestFirst"}` + "\n"},
		{"duplicate-package", run + `{"Action":"pass","Package":"other","Package":"fixture","Test":"TestFirst"}` + "\n"},
		{"package-unicode-fold", run + `{"Action":"pass","PacKage":"other","Package":"fixture","Test":"TestFirst"}` + "\n"},
		{"duplicate-test", run + `{"Action":"pass","Package":"fixture","Test":"other","Test":"TestFirst"}` + "\n"},
		{"test-unicode-fold", run + `{"Action":"pass","Package":"fixture","Teſt":"other","Test":"TestFirst"}` + "\n"},
		{"identical-action-values", run + `{"Action":"pass","Action":"pass","Package":"fixture","Test":"TestFirst"}` + "\n"},
		{"multiple-objects-on-line", run + strings.TrimSuffix(pass, "\n") + "{}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := receipt{
				ExpectedTests: []string{test},
				TestEvents:    map[string]string{test: "NOT RUN"},
				PackageResult: "NOT RUN",
			}
			err := parseTestResults([]byte(start+tc.events+finish), pkg, &report)
			path := filepath.Join(t.TempDir(), "receipt.json")
			finalErr := finalizeReceipt(&report, err, func(report *receipt) error {
				return writeReceipt(path, report)
			})

			raw, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			var saved receipt
			require.NoError(t, json.Unmarshal(raw, &saved))
			require.Equal(t, "FAIL", saved.Status)
			require.Error(t, err)
			require.Error(t, finalErr)
		})
	}
}

func TestResultReceiptUTF8(t *testing.T) {
	const start = "{\"Action\":\"start\",\"Package\":\"fixture\"}\n" +
		"{\"Action\":\"run\",\"Package\":\"fixture\",\"Test\":\"TestFirst\"}\n"
	const finish = "{\"Action\":\"pass\",\"Package\":\"fixture\",\"Test\":\"TestFirst\"}\n" +
		"{\"Action\":\"pass\",\"Package\":\"fixture\"}\n"
	output := func(value string) string {
		return "{\"Action\":\"output\",\"Package\":\"fixture\",\"Test\":\"TestFirst\",\"Output\":\"" + value + "\"}\n"
	}

	for _, tc := range []struct {
		name  string
		event string
		valid bool
	}{
		{"bare-ff-in-output", output("synthetic-sentinel\xff"), false},
		{"invalid-action", "{\"Action\":\"out\xffput\",\"Package\":\"fixture\"}\n", false},
		{"invalid-test", "{\"Action\":\"output\",\"Package\":\"fixture\",\"Test\":\"TestFirst\xff\"}\n", false},
		{"overlong-encoding", output("\xc0\xaf"), false},
		{"incomplete-sequence", output("\xe2\x82"), false},
		{"encoded-surrogate", output("\xed\xa0\x80"), false},
		{"ascii", output("test output"), true},
		{"multibyte", output("测试 café"), true},
		{"replacement-character", output("\ufffd"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := receipt{
				ExpectedTests: []string{"TestFirst"},
				TestEvents:    map[string]string{"TestFirst": "NOT RUN"},
				PackageResult: "NOT RUN",
			}
			parseErr := parseTestResults([]byte(start+tc.event+finish), "fixture", &report)
			path := filepath.Join(t.TempDir(), "receipt.json")
			finalErr := finalizeReceipt(&report, parseErr, func(report *receipt) error {
				return writeReceipt(path, report)
			})
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			var saved receipt
			require.NoError(t, json.Unmarshal(data, &saved))
			require.Equal(t, "PASS", saved.PackageResult)
			require.Equal(t, "PASS", saved.TestEvents["TestFirst"])
			if tc.valid {
				require.NoError(t, parseErr)
				require.NoError(t, finalErr)
				require.Equal(t, "PASS", saved.Status)
				require.Empty(t, saved.ResultProblems)
				return
			}
			require.Equal(t, "FAIL", saved.Status)
			require.Error(t, parseErr)
			require.Error(t, finalErr)
			require.Equal(t, []string{"unrecognized test output at line 3"}, saved.ResultProblems)
			require.NotContains(t, saved.Failure, "synthetic-sentinel")
		})
	}
}

func TestReceiptDeliveryFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing")
	require.NoError(t, os.WriteFile(path, []byte("prior"), 0600))
	report := receipt{TestEvents: map[string]string{"TestFirst": "PASS"}}
	err := finalizeReceipt(&report, nil, func(report *receipt) error { return writeReceipt(path, report) })
	require.ErrorContains(t, err, "deliver execution receipt")
	require.Equal(t, "FAIL", report.Status)
	require.Equal(t, "PASS", report.TestEvents["TestFirst"])
	old, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "prior", string(old))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestRunnerProcessFixture(t *testing.T) {
	switch os.Getenv("PGTEST_PROCESS_FIXTURE") {
	case "wait":
		time.Sleep(10 * time.Second)
	case "exit":
		_, _ = fmt.Fprintln(os.Stdout, "fixture stdout")
		_, _ = fmt.Fprintln(os.Stderr, "fixture stderr")
		os.Exit(7)
	}
}

func TestOwnedProcessExitAndCancellation(t *testing.T) {
	args := []string{"-test.run=^TestRunnerProcessFixture$"}
	t.Run("nonzero", func(t *testing.T) {
		p, result, err := runCommand(t.Context(), append(os.Environ(), "PGTEST_PROCESS_FIXTURE=exit"), os.Args[0], args...)
		require.Error(t, err)
		require.NotNil(t, result.ExitCode)
		require.Equal(t, 7, *result.ExitCode)
		require.True(t, result.GroupGone)
		require.True(t, result.OutputComplete)
		require.Contains(t, string(p.stdout()), "fixture stdout")
		require.Contains(t, p.output[1].buffer.String(), "fixture stderr")
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		p, err := startProcess(append(os.Environ(), "PGTEST_PROCESS_FIXTURE=wait"), os.Args[0], args...)
		require.NoError(t, err)
		cancel()
		start := time.Now()
		result, err := p.finish(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.True(t, result.Started && result.GroupGone && result.OutputComplete)
		require.Less(t, time.Since(start), processStopBudget)
	})
}

func TestOwnedProcessUnclosedPipeRetainsWork(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	p, err := startProcess(append(os.Environ(), "PGTEST_PROCESS_FIXTURE=exit"), os.Args[0], "-test.run=^TestRunnerProcessFixture$")
	require.NoError(t, err)
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("fixture process did not exit")
	}

	// Simulate a descriptor inherited outside the known group. This test owns
	// the writer and can prove that no separate child needs to be terminated.
	original := p.output[0]
	require.NoError(t, <-original.done)
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer w.Close()
	stream := &streamCapture{file: r, done: make(chan error, 1)}
	p.output[0] = stream
	go func() {
		_, err := io.Copy(stream, r)
		stream.done <- errors.Join(err, r.Close())
	}()

	start := time.Now()
	result, err := p.finish(t.Context())
	require.ErrorContains(t, err, "output pipe did not reach EOF")
	require.True(t, result.GroupGone)
	require.False(t, result.OutputComplete)
	require.Less(t, time.Since(start), outputDrainBudget+time.Second)
	work := t.TempDir()
	report := receipt{Processes: map[string]processReceipt{"go_test": result}}
	require.Error(t, cleanupWork(work, &report))
	require.DirExists(t, work)
	require.Equal(t, work, report.RetainedWork)
}

func TestInitDBTimeoutAndCleanup(t *testing.T) {
	bin := t.TempDir()
	executable, err := os.Executable()
	require.NoError(t, err)
	script := fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestRunnerProcessFixture$\n", executable)
	require.NoError(t, os.WriteFile(filepath.Join(bin, "initdb"), []byte(script), 0700))
	work, err := os.MkdirTemp("", "pgtest-unit-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(work)) })
	report := receipt{Processes: make(map[string]processReceipt)}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, err = initCluster(ctx, work, bin, append(os.Environ(), "PGTEST_PROCESS_FIXTURE=wait"), &report)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	process := report.Processes["initdb"]
	require.True(t, process.Started && process.GroupGone && process.OutputComplete)
	require.NoError(t, cleanupWork(work, &report))
	require.True(t, report.WorkRemoved)
	require.NoDirExists(t, work)
}

type stalledWriter struct {
	release <-chan struct{}
	done    chan<- struct{}
}

func (s stalledWriter) Write(b []byte) (int, error) {
	<-s.release
	close(s.done)
	return len(b), nil
}

func TestBoundedOutputForwarding(t *testing.T) {
	release, done := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	err := forwardOutput(ctx, stalledWriter{release, done}, []byte("fixture"))
	close(release)
	<-done
	require.ErrorIs(t, err, context.DeadlineExceeded)
	var buf bytes.Buffer
	require.NoError(t, forwardOutput(t.Context(), &buf, []byte("fixture")))
	require.Equal(t, "fixture", buf.String())
}

func TestCleanupIOFailureKeepsTestResults(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission failure requires an unprivileged test user")
	}
	parent := t.TempDir()
	work := filepath.Join(parent, "work")
	require.NoError(t, os.Mkdir(work, 0700))
	require.NoError(t, os.Chmod(parent, 0500))
	t.Cleanup(func() { require.NoError(t, os.Chmod(parent, 0700)) })
	report := receipt{TestEvents: map[string]string{"TestFirst": "PASS"}}
	err := cleanupWork(work, &report)
	require.Error(t, err)
	require.Equal(t, work, report.RetainedWork)
	path := filepath.Join(t.TempDir(), "receipt")
	require.Error(t, finalizeReceipt(&report, err, func(report *receipt) error { return writeReceipt(path, report) }))
	require.Equal(t, "FAIL", report.Status)
	require.Equal(t, "PASS", report.TestEvents["TestFirst"])
}
