package pgtest

import (
	"errors"
	"flag"
	"os"
	"regexp"
	"strings"
	"testing"
)

const LegacyOptIn = "MS_ONCALL_CORE_MIGRATION_TEST_POSTGRES_ENABLE"

var ErrRun = errors.New("test requires an active private pgtest Runner admission")

// AdmitTestProcess uses the Runner's live, process-group-bound grant.
// DB_URL alone is ignored, including when it names a valid live server.
func AdmitTestProcess() (*Admission, error) {
	mode, modeSet := os.LookupEnv(ModeEnv)
	identity, identitySet := os.LookupEnv(IdentityEnv)
	if !modeSet && !identitySet && os.Getenv(LegacyOptIn) != "1" {
		return nil, nil
	}
	if mode != Isolated {
		return nil, ErrRun
	}
	raw := os.Getenv("DB_URL")
	a, err := prepareAdmission(raw, identity)
	if err != nil {
		return nil, err
	}
	if a.runPattern, err = a.testRun(); err != nil {
		return nil, ErrRun
	}
	if _, err := a.parse(raw, a.id.Database); err != nil {
		return nil, err
	}
	return a, nil
}

func selectedPattern() string {
	if run := flag.Lookup("test.run"); run != nil {
		return run.Value.String()
	}
	return ""
}

// CheckSelection validates the actual test flags. An ordinary package test
// can skip an unselected database fixture, while an explicit matching -run
// or obsolete opt-in without admission fails before the fixture starts.
func (a *Admission) CheckSelection(testName string) (bool, error) {
	pattern := selectedPattern()
	if a == nil {
		if pattern == "" || pattern == "." || pattern == ".*" {
			return false, nil
		}
		top, _, subtest := strings.Cut(pattern, "/")
		if subtest && (top == "" || top == "." || top == ".*") {
			return false, ErrRun
		}
		if testName == "" {
			return false, ErrRun
		}
		name, _, _ := strings.Cut(testName, "/")
		selected, _ := regexp.MatchString(top, name)
		if selected {
			return false, ErrRun
		}
		return false, nil
	}
	if a.runPattern != pattern {
		return false, ErrRun
	}
	if testName != "" {
		top, _, _ := strings.Cut(testName, "/")
		if selected, _ := regexp.MatchString(pattern, top); !selected {
			return false, ErrRun
		}
	}
	return true, nil
}

// Require checks admission and test selection before an integration fixture
// performs any work.
func Require(t testing.TB) *Admission {
	t.Helper()
	a, err := AdmitTestProcess()
	if err != nil {
		t.Fatal(err)
	}
	ok, err := a.CheckSelection(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Skip("PostgreSQL integration requires a private pgtest Runner selection")
	}
	return a
}
