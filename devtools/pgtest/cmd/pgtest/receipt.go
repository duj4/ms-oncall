//go:build unix

package main

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var markerPattern = regexp.MustCompile(`^pgtest_[a-f0-9]{32}$`)

var requiredTools = []string{
	"initdb_version", "pg_ctl_version", "postgres_version", "pg_controldata_version",
	"go_version", "mailpit_version", "list_tests", "initdb", "pg_controldata", "go_test",
}

// Reconcile after the deferred shutdown steps. A passing Go package, a
// complete selection and verified resource release are independent facts.
func (r *receipt) reconcile() error {
	r.TopLevel, r.Subtests = make(map[string]int), make(map[string]int)
	for name, result := range r.TestEvents {
		if strings.Contains(name, "/") {
			r.Subtests[result]++
		} else {
			r.TopLevel[result]++
		}
	}

	r.Execution = "NOT RUN"
	if r.TestsStarted {
		r.Execution = "FAIL"
		if r.completeSelection() {
			r.Execution = "PASS"
		}
	}
	r.Cleanup = "NOT RUN"
	if r.WorkDirectory != "" {
		r.Cleanup = "PASS"
		server := r.Processes["postgres"]
		if !r.WorkRemoved || r.RetainedWork != "" || !r.processesReaped() ||
			(server.Started && (!server.succeeded() || !r.ClusterStopped || !r.SocketRemoved)) ||
			(r.TestsStarted && (!r.validRelease() || !r.TestProcessesGone || !r.DatabaseCheck || len(r.InitialDatabases) == 0 ||
				!slices.Equal(r.InitialDatabases, r.FinalDatabases) || r.ResidualDatabases != 0)) {
			r.Cleanup = "FAIL"
		}
	}
	if r.Execution != "PASS" || r.Cleanup != "PASS" {
		return errors.New("private test execution or cleanup not verified")
	}
	return nil
}

func (r *receipt) processesReaped() bool {
	for _, p := range r.Processes {
		if p.Started && (p.PipeUnverified || !p.GroupGone || (!p.OutputComplete && !p.Truncated) || p.ExitCode == nil) {
			return false
		}
	}
	return true
}

func (p processReceipt) succeeded() bool {
	return p.Started && !p.Truncated && p.OutputComplete && p.ExitCode != nil && *p.ExitCode == 0
}

func (r *receipt) validExecution() bool {
	system, err := strconv.ParseUint(r.SystemID, 10, 64)
	if err != nil || system == 0 || strconv.FormatUint(system, 10) != r.SystemID || !r.validInstance() || !markerPattern.MatchString(r.ClusterMarker) ||
		r.PostgreSQLVersion != postgresVersion || r.MailpitVersion == "" {
		return false
	}
	target, pattern, expected, err := resolveSelection(r.Suite, r.Selection)
	if err != nil || len(expected) == 0 || !slices.Equal(expected, r.ExpectedTests) ||
		!slices.Equal(r.TestCommand, testCommand(target, pattern, r.Timeout, r.Race)) ||
		!r.IdentityMatched || !r.SocketOnly || !r.Processes["postgres"].Started ||
		r.TestExitCode == nil || !r.TestsStarted || len(r.UnexpectedTests) != 0 || len(r.UnexpectedResults) != 0 {
		return false
	}
	for _, tool := range requiredTools {
		p := r.Processes[tool]
		if tool == "go_test" {
			if !p.Started || p.Truncated || !p.OutputComplete || p.ExitCode == nil || *p.ExitCode != *r.TestExitCode {
				return false
			}
		} else if !p.succeeded() {
			return false
		}
	}
	return true
}

func (r *receipt) completeSelection() bool {
	if !r.validExecution() || *r.TestExitCode != 0 || r.PackageResult != "PASS" || r.invalidStream || len(r.ResultProblems) != 0 {
		return false
	}
	expected := r.ExpectedTests
	for _, name := range expected {
		if r.TestEvents[name] != "PASS" {
			return false
		}
	}
	for name, result := range r.TestEvents {
		if result != "PASS" {
			return false
		}
		if _, ok := slices.BinarySearch(expected, name); ok {
			continue
		}
		top, child, _ := strings.Cut(name, "/")
		if _, selected := slices.BinarySearch(expected, top); !selected || child == "" || !suites[r.Suite].allowsDynamicChildren(top) {
			return false
		}
	}
	return true
}
