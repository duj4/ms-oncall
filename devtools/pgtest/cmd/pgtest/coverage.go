//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Coverage is deliberately scoped to the two complete, non-race suites.
// Bind every batch to an independently discovered inventory, the actual
// ordinary run, executable, checkout contents and a fresh run ID.
type coveragePlan struct {
	Run, Source, Runner, Go, Mailpit, Ordinary string
	Head, Tree                                 string
	OrdinaryStart, Ready                       int64
	Tests                                      map[string][]string
}

var coverageSuites = []string{"legacy-migration", "legacy-smoke"}
var errCoverage = errors.New("invalid or inconsistent coverage evidence")

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func coverageIdentity() (coveragePlan, error) {
	var id coveragePlan
	path, err := os.Executable()
	if err != nil {
		return id, errCoverage
	}
	binary, err := os.ReadFile(path)
	if err != nil {
		return id, errCoverage
	}
	id.Runner = digest(binary)
	env := privateEnv(os.Environ())
	version := exec.Command("go", "env", "GOVERSION")
	version.Env = env
	out, err := version.Output()
	if err != nil || strings.TrimSpace(string(out)) != runtime.Version() {
		return id, errCoverage
	}
	id.Go = runtime.Version()
	lock, err := os.ReadFile("mailpit.version")
	if err != nil {
		return id, errCoverage
	}
	id.Mailpit = strings.TrimSpace(string(lock))
	// Include new files before staging. The content identity survives a
	// normal commit. Include the locally built, ignored web embed as well.
	raw, err := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "-z").Output()
	if err != nil || len(raw) == 0 {
		return id, errCoverage
	}
	files := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	id.Head, id.Tree, err = revision("HEAD")
	if err != nil {
		return id, errCoverage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	static, err := buildFiles(ctx, env)
	if err != nil {
		return id, errCoverage
	}
	files = append(files, static...)
	slices.Sort(files)
	h := sha256.New()
	for _, file := range slices.Compact(files) {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() {
			return id, errCoverage
		}
		contents, err := os.ReadFile(file)
		if err != nil {
			return id, errCoverage
		}
		fmt.Fprintf(h, "%s\x00%o\x00%x\n", file, info.Mode()&0111, sha256.Sum256(contents))
	}
	id.Source = fmt.Sprintf("%x", h.Sum(nil))
	return id, nil
}

func (p coveragePlan) current() bool {
	id, err := coverageIdentity()
	return err == nil && id.Source == p.Source && id.Runner == p.Runner && id.Go == p.Go && id.Mailpit == p.Mailpit && p.sameRevision(id)
}

// Read only the Runner's exact wire format. Unmarshalling alone would
// silently accept duplicate fields, aliases or a missing zero value.
func canonicalFile(path string, v any) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, v) != nil {
		return "", errCoverage
	}
	encoded, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, append(encoded, '\n')) {
		return "", errCoverage
	}
	return digest(raw), nil
}

func loadPlan(dir string) (coveragePlan, string, error) {
	var plan coveragePlan
	hash, err := canonicalFile(filepath.Join(dir, "plan.json"), &plan)
	if err != nil || !filepath.IsAbs(dir) || len(plan.Run) != 32 || len(plan.Ordinary) != 64 || plan.OrdinaryStart <= 0 || plan.Ready <= plan.OrdinaryStart || !plan.current() || len(plan.Tests) != len(coverageSuites) {
		return plan, "", errCoverage
	}
	for _, suite := range coverageSuites {
		names := plan.Tests[suite]
		if len(names) == 0 || !slices.IsSorted(names) {
			return plan, "", errCoverage
		}
		for i, name := range names {
			if !exactTestName.MatchString(name) || i > 0 && name == names[i-1] {
				return plan, "", errCoverage
			}
		}
	}
	return plan, hash, nil
}

func packageID(suite string) string {
	return "github.com/target/goalert/" + strings.TrimPrefix(suites[suite].target, "./")
}

// Output payloads may be redacted. Hash all result-bearing events in
// order, including output event ownership, without copying their text.
func eventDigest(raw []byte) (string, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return "", errCoverage
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	scan := bufio.NewScanner(bytes.NewReader(raw))
	scan.Buffer(nil, 4<<20)
	for scan.Scan() {
		ev, ok := decodeTestEvent(scan.Bytes())
		if !ok || ev.Package == "" || enc.Encode(ev) != nil {
			return "", errCoverage
		}
	}
	if scan.Err() != nil {
		return "", errCoverage
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func ordinaryResults(raw []byte, plan coveragePlan) (map[string]map[string]string, error) {
	hash, err := eventDigest(raw)
	if err != nil || hash != plan.Ordinary {
		return nil, errCoverage
	}
	parts := map[string]*bytes.Buffer{}
	for line := range bytes.SplitSeq(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'}) {
		e, ok := decodeTestEvent(line)
		stamp, err := time.Parse(time.RFC3339Nano, e.Time)
		if !ok || err != nil || stamp.UnixNano() < plan.OrdinaryStart || stamp.UnixNano() > plan.Ready {
			return nil, errCoverage
		}
		if parts[e.Package] == nil {
			parts[e.Package] = new(bytes.Buffer)
		}
		parts[e.Package].Write(line)
		parts[e.Package].WriteByte('\n')
	}
	results := map[string]map[string]string{}
	for pkg, part := range parts {
		r := receipt{PackageResult: "NOT RUN", TestEvents: map[string]string{}}
		for _, suite := range coverageSuites {
			if pkg == packageID(suite) {
				r.Suite = suite
			}
		}
		if parsePackage(part.Bytes(), pkg, &r, true) != nil {
			return nil, errCoverage
		}
		results[pkg] = r.TestEvents
	}
	for _, suite := range coverageSuites {
		var actual []string
		for name := range results[packageID(suite)] {
			if !strings.Contains(name, "/") {
				actual = append(actual, name)
			}
		}
		slices.Sort(actual)
		if len(actual) == 0 || !slices.Equal(actual, plan.Tests[suite]) {
			return nil, errCoverage
		}
	}
	return results, nil
}

func discoverCoverage(ctx context.Context, timeout time.Duration) (map[string][]string, error) {
	tests := map[string][]string{}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	env := privateEnv(os.Environ())
	for _, suite := range coverageSuites {
		p, status, err := runCommand(ctx, env, "go", "test", "-buildvcs=false", "-list", "^Test", suites[suite].target)
		if err != nil || !status.succeeded() {
			return nil, errors.New("coverage discovery failed")
		}
		for line := range strings.SplitSeq(string(p.stdout()), "\n") {
			if strings.HasPrefix(line, "Test") {
				tests[suite] = append(tests[suite], line)
			}
		}
		slices.Sort(tests[suite])
	}
	return tests, nil
}

func coverageCommand(ctx context.Context, opts options, ordinary bool) error {
	if !ordinary {
		plan, hash, err := loadPlan(opts.coverage)
		if err != nil {
			return err
		}
		if !plan.rebuilt(ctx) {
			return errors.New("coverage runner differs from source build")
		}
		fresh, err := discoverCoverage(ctx, opts.timeout)
		if err != nil || !reflect.DeepEqual(fresh, plan.Tests) {
			return errCoverage
		}
		result, err := compareCoverage(opts.coverage, plan, hash)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	plan, err := coverageIdentity()
	if err != nil {
		return err
	}
	if !plan.rebuilt(ctx) {
		return errors.New("coverage runner differs from source build")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errCoverage
	}
	plan.Run = fmt.Sprintf("%x", nonce)
	plan.Tests, err = discoverCoverage(ctx, opts.timeout)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	env := privateEnv(os.Environ())
	plan.OrdinaryStart = time.Now().UnixNano()
	p, status, runErr := runCommand(ctx, env, "go", "test", "-json", "-count=1", "./...")
	forward, stop := context.WithTimeout(context.Background(), outputDrainBudget)
	defer stop()
	if err := forwardOutput(forward, os.Stdout, p.stdout()); err != nil {
		return err
	}
	if runErr != nil || !status.succeeded() || !plan.current() {
		return errors.New("ordinary Go run or source check failed")
	}
	plan.Ready = time.Now().UnixNano()
	plan.Ordinary, err = eventDigest(p.stdout())
	if err != nil {
		return err
	}
	if _, err := ordinaryResults(p.stdout(), plan); err != nil {
		return errors.New("ordinary results do not match discovery")
	}
	return writeReceipt(filepath.Join(opts.coverage, "plan.json"), plan)
}

type comparisonRow struct {
	PrivateSkipped, PrivateNotRun                        int
	Test, Ordinary, Private, Execution, Cleanup, Receipt string
	SkippedDescendants                                   int
}
type comparison struct {
	Plan string
	Rows []comparisonRow
}

func checkBatch(r receipt, raw []byte, exit int, plan coveragePlan, hash string) error {
	got, err := eventDigest(raw)
	if err != nil || got != r.EventsDigest || r.Plan != hash || r.MailpitVersion != plan.Mailpit || r.Race ||
		len(plan.Tests[r.Suite]) == 0 || !r.validExecution() || len(r.Processes) != len(requiredTools)+1 {
		return errCoverage
	}
	timeout, err := time.ParseDuration(r.Timeout)
	if err != nil || timeout < time.Second || timeout > 30*time.Minute || timeout.String() != r.Timeout || r.Admitted < plan.Ready || r.Released > time.Now().UnixNano() || r.GoEnd-r.GoStart > int64(timeout)+int64(processStopBudget+outputDrainBudget) {
		return errCoverage
	}
	replay := receipt{Suite: r.Suite, ExpectedTests: r.ExpectedTests, PackageResult: "NOT RUN", TestEvents: map[string]string{}}
	for _, name := range r.ExpectedTests {
		replay.TestEvents[name] = "NOT RUN"
	}
	parseErr := parseTestResults(raw, packageID(r.Suite), &replay)
	if replay.PackageResult != "PASS" && replay.PackageResult != "FAIL" {
		return errCoverage
	}
	for test, status := range replay.TestEvents {
		if status == "SKIP" && !disabledCase(r.Suite, test) {
			return errCoverage
		}
	}
	if !r.containsEvents(raw) || replay.invalidStream || !maps.Equal(replay.TestEvents, r.TestEvents) || !reflect.DeepEqual(replay.ResultProblems, r.ResultProblems) ||
		replay.PackageResult != r.PackageResult || (*r.TestExitCode != 0 && *r.TestExitCode != 1) || (*r.TestExitCode == 1) != (r.PackageResult == "FAIL") {
		return errCoverage
	}
	saved := r
	validity := r.reconcile()
	if !reflect.DeepEqual(r, saved) || r.Cleanup != "PASS" ||
		(validity == nil) != (parseErr == nil) || (r.Status != "PASS" && r.Status != "FAIL") ||
		(r.Status == "PASS") != (validity == nil) || (r.Failure == "") != (validity == nil) ||
		exit != 0 && exit != 1 || (exit == 0) != (validity == nil) {
		return errCoverage
	}
	return nil
}

func readRun(dir, name string) ([]byte, int, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name+".log"))
	if err != nil {
		return nil, 0, errCoverage
	}
	code, err := os.ReadFile(filepath.Join(dir, name+".exit"))
	if err != nil || string(code) != "0\n" && string(code) != "1\n" {
		return nil, 0, errCoverage
	}
	return raw, int(code[0] - '0'), nil
}

func compareCoverage(dir string, plan coveragePlan, hash string) (comparison, error) {
	var empty comparison
	raw, exit, err := readRun(dir, "ordinary")
	if err != nil || exit != 0 {
		return empty, errCoverage
	}
	ordinary, err := ordinaryResults(raw, plan)
	if err != nil {
		return empty, err
	}
	pending := map[string]bool{}
	for suite, names := range plan.Tests {
		for _, name := range names {
			pending[packageID(suite)+"/"+name] = true
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return empty, errCoverage
	}
	result := comparison{Plan: hash}
	used := map[string]bool{}
	expectedFiles := map[string]bool{"plan.json": true, "ordinary.log": true, "ordinary.exit": true}
	for _, file := range files {
		if file.Name() == "plan.json" || !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(file.Name(), ".json")
		if name == "" || name == "ordinary" {
			return empty, errCoverage
		}
		var r receipt
		if _, err := canonicalFile(filepath.Join(dir, file.Name()), &r); err != nil {
			return empty, err
		}
		raw, exit, err := readRun(dir, name)
		if err != nil || checkBatch(r, raw, exit, plan, hash) != nil || !newInstance(r, used) || !checkAdmission(filepath.Join(dir, name+".instance"), &r) {
			return empty, errCoverage
		}

		for _, suffix := range []string{".json", ".log", ".exit", ".instance"} {
			expectedFiles[name+suffix] = true
		}
		pkg := packageID(r.Suite)
		for _, test := range r.ExpectedTests {
			if strings.Contains(test, "/") {
				continue
			}
			full := pkg + "/" + test
			if !pending[full] {
				return empty, errCoverage
			}
			delete(pending, full)
			row := comparisonRow{Test: full, Ordinary: ordinary[pkg][test], Private: r.TestEvents[test], Execution: r.Execution, Cleanup: r.Cleanup, Receipt: r.Status}
			for child, status := range ordinary[pkg] {
				if !strings.HasPrefix(child, test+"/") {
					continue
				}
				if r.TestEvents[child] == "" {
					return empty, errCoverage
				}
				if status == "SKIP" {
					row.SkippedDescendants++
				}
			}
			for child, status := range r.TestEvents {
				if !strings.HasPrefix(child, test+"/") {
					continue
				}
				switch status {
				case "SKIP":
					row.PrivateSkipped++
				case "NOT RUN":
					row.PrivateNotRun++
				}
			}
			result.Rows = append(result.Rows, row)
		}
	}
	for _, file := range files {
		if !file.Type().IsRegular() || !expectedFiles[file.Name()] {
			return empty, errCoverage
		}
	}
	if len(pending) != 0 || len(result.Rows) == 0 {
		return empty, errCoverage
	}
	return result, nil
}
