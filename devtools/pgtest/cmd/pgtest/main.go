//go:build unix

// pgtest runs Core smoke tests against a disposable Unix-socket-only cluster.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/target/goalert/devtools/pgtest"
)

const (
	postgresVersion = "17.11"
	testRole        = "goalert_pgtest"
	initialDB       = "postgres"
	socketPort      = 5432 // The private directory namespaces the port.
)

type options struct {
	pgBin, mailpit, selection, suite, receipt, coverage string
	race, extra                                         bool
	timeout                                             time.Duration
}

type receipt struct {
	runTimes
	Socket            string                    `json:"socket,omitempty"`
	Plan              string                    `json:"plan,omitempty"`
	EventsDigest      string                    `json:"events_digest,omitempty"`
	Selection         string                    "json:\"selection\""
	Suite             string                    "json:\"suite\""
	Race              bool                      "json:\"race\""
	Timeout           string                    "json:\"timeout\""
	ExpectedTests     []string                  "json:\"expected_tests\""
	TestCommand       []string                  "json:\"test_command,omitempty\""
	PostgreSQLVersion string                    "json:\"postgresql_version,omitempty\""
	MailpitVersion    string                    "json:\"mailpit_version,omitempty\""
	SocketOnly        bool                      "json:\"socket_only\""
	IdentityMatched   bool                      "json:\"identity_matched\""
	SystemID          string                    "json:\"system_id,omitempty\""
	ClusterMarker     string                    "json:\"cluster_marker,omitempty\""
	Processes         map[string]processReceipt "json:\"processes,omitempty\""
	TestsStarted      bool                      "json:\"tests_started\""
	TestProcessesGone bool                      "json:\"test_process_group_gone\""
	TestExitCode      *int                      "json:\"test_exit_code\""
	TestEvents        map[string]string         "json:\"test_events\""
	TopLevel          map[string]int            "json:\"top_level\""
	Subtests          map[string]int            "json:\"subtests\""
	Execution         string                    "json:\"execution\""
	Cleanup           string                    "json:\"cleanup\""
	PackageResult     string                    "json:\"package_result\""
	UnexpectedTests   []string                  "json:\"unexpected_tests,omitempty\""
	UnexpectedResults map[string]string         "json:\"unexpected_results,omitempty\""
	ResultProblems    []string                  "json:\"result_problems,omitempty\""
	InitialDatabases  []string                  "json:\"initial_databases,omitempty\""
	FinalDatabases    []string                  "json:\"final_databases,omitempty\""
	DatabaseCheck     bool                      "json:\"database_check_completed\""
	ResidualDatabases int                       "json:\"residual_databases\""
	ClusterStopped    bool                      "json:\"cluster_stopped\""
	SocketRemoved     bool                      "json:\"socket_removed\""
	WorkDirectory     string                    "json:\"work_directory,omitempty\""
	WorkRemoved       bool                      "json:\"work_removed\""
	RetainedWork      string                    "json:\"retained_work,omitempty\""
	Status            string                    "json:\"status\""
	Failure           string                    "json:\"failure,omitempty\""

	invalidStream          bool
	testOutput, testStderr []byte
}

func main() {
	var opts options
	flag.StringVar(&opts.pgBin, "pg-bin", "", "absolute path to the PostgreSQL 17.11 bin directory")
	flag.StringVar(&opts.mailpit, "mailpit", "", "absolute path to the verified Mailpit binary")
	flag.StringVar(&opts.selection, "run", "", "required exact test name, anchored list of names, or all")
	flag.StringVar(&opts.suite, "suite", "smoke", "name of the versioned test suite")
	flag.StringVar(&opts.receipt, "receipt", "", "required absolute path to a new JSON receipt")
	flag.BoolVar(&opts.race, "race", false, "run the Go race detector")
	flag.DurationVar(&opts.timeout, "timeout", 10*time.Minute, "test timeout, including compilation")
	flag.StringVar(&opts.coverage, "coverage", "", "absolute directory for the full Smoke and Migration comparison")
	ordinary := flag.Bool("ordinary", false, "discover coverage plan and run ordinary Go")
	compare := flag.Bool("compare", false, "verify saved events and receipts against the coverage plan")
	flag.Parse()
	opts.extra = flag.NArg() != 0

	report := receipt{Selection: opts.selection, Suite: opts.suite, Race: opts.race, Timeout: opts.timeout.String(), Status: "FAIL", PackageResult: "NOT RUN", Processes: make(map[string]processReceipt)}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if *ordinary || *compare {
		defer stop()
		if *ordinary == *compare || opts.extra || opts.receipt != "" || opts.race || opts.selection != "" || !filepath.IsAbs(opts.coverage) {
			fmt.Fprintln(os.Stderr, "provide -coverage and exactly one comparison mode")
			os.Exit(1)
		}
		if err := coverageCommand(ctx, opts, *ordinary); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	err := run(ctx, opts, &report)
	err = errors.Join(err, ctx.Err())
	stop()
	forward, cancel := context.WithTimeout(context.Background(), outputDrainBudget)
	err = errors.Join(err, forwardOutput(forward, os.Stdout, report.testOutput),
		forwardOutput(forward, os.Stderr, report.testStderr))
	cancel()
	err = finalizeReceipt(&report, err, func(report *receipt) error { return writeReceipt(opts.receipt, report) })
	if err != nil {
		diagnostic, cancel := context.WithTimeout(context.Background(), outputDrainBudget)
		_ = forwardOutput(diagnostic, os.Stderr, []byte(err.Error()+"\n"))
		cancel()
		os.Exit(1)
	}
}

func finalizeReceipt(report *receipt, runErr error, deliver func(*receipt) error) error {
	runErr = errors.Join(runErr, report.reconcile())
	if runErr == nil {
		report.Status = "PASS"
	} else {
		report.Status = "FAIL"
		report.Failure = runErr.Error()
	}
	if err := deliver(report); err != nil {
		runErr = errors.Join(runErr, fmt.Errorf("deliver execution receipt: %w", err))
		report.Status = "FAIL"
		report.Failure = runErr.Error()
	}
	return runErr
}

// Link publishes the receipt exclusively, after writing, syncing and closing
// have succeeded. A failed write or close never exposes PASS at the target.
func writeReceipt(path string, report any) error {
	if !filepath.IsAbs(path) {
		return errors.New("provide an absolute receipt path")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".pgtest-receipt-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	writeErr := json.NewEncoder(file).Encode(report)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Link(file.Name(), path)
}

func run(ctx context.Context, opts options, report *receipt) (runErr error) {
	target, pattern, expected, err := resolveSelection(opts.suite, opts.selection)
	if err != nil {
		return err
	}
	if opts.coverage != "" {
		plan, digest, err := loadPlan(opts.coverage)
		if err != nil || opts.race || len(plan.Tests[opts.suite]) == 0 || filepath.Dir(opts.receipt) != opts.coverage {
			return errors.New("invalid coverage plan, target or receipt location")
		}
		report.Plan = digest
		defer func() {
			_, after, checkErr := loadPlan(opts.coverage)
			if checkErr != nil || after != digest {
				runErr = errors.Join(runErr, errors.New("coverage inputs changed during execution"))
			}
		}()
	}
	report.ExpectedTests = expected
	report.TestEvents = make(map[string]string, len(expected))
	for _, name := range expected {
		report.TestEvents[name] = "NOT RUN"
	}
	if opts.extra || opts.timeout < time.Second || opts.timeout > 30*time.Minute {
		return errors.New("provide a timeout between one second and 30 minutes and no positional arguments")
	}
	if !filepath.IsAbs(opts.receipt) {
		return errors.New("provide an absolute receipt path")
	}
	if _, err := os.Lstat(opts.receipt); !errors.Is(err, os.ErrNotExist) {
		return errors.New("receipt destination must be a new file")
	}
	inherited := os.Environ()
	env := privateEnv(inherited)
	// pgx also parses in this runner process before any test subprocess starts.
	for _, entry := range inherited {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "PG") {
			if err := os.Unsetenv(key); err != nil {
				return errors.New("isolate inherited PostgreSQL settings")
			}
		}
	}
	if runtime.GOOS != "linux" {
		return errors.New("private PostgreSQL test process admission requires Linux")
	}
	if err := checkTools(ctx, opts, env, report); err != nil {
		return err
	}
	tmp := os.Getenv("TMPDIR")
	if !filepath.IsAbs(tmp) {
		return errors.New("set TMPDIR to an absolute, preflight-verified temporary directory")
	}
	tmp, err = filepath.EvalSymlinks(tmp)
	if err != nil {
		return errors.New("resolve TMPDIR")
	}
	work, err := os.MkdirTemp(tmp, "pgtest-")
	if err != nil {
		return fmt.Errorf("create task directory: %w", err)
	}

	var server *postmaster
	defer func() {
		if server != nil {
			if !report.processesReaped() {
				report.RetainedWork = work
				runErr = errors.Join(runErr, errors.New("private cluster retained: unverified test process exit or pipe ownership"))
				return
			}
			status, stopErr := server.stop()
			report.Processes["postgres"] = status
			report.ClusterStopped = stopErr == nil
			if report.ClusterStopped {
				report.Stopped = time.Now().UnixNano()
			}
			report.SocketRemoved = server.socketRemoved()
			if !report.ClusterStopped || !report.SocketRemoved {
				runErr = errors.Join(runErr, stopErr, errors.New("private PostgreSQL shutdown could not be verified"))
				report.RetainedWork = work
			}
		}
		runErr = errors.Join(runErr, cleanupWork(work, report))
		if report.WorkRemoved {
			report.Released = time.Now().UnixNano()
		}
	}()

	report.WorkDirectory = work
	toolTmp := filepath.Join(work, "tmp")
	if err := os.Mkdir(toolTmp, 0700); err != nil {
		return fmt.Errorf("create private child temporary directory: %w", err)
	}
	// Keep test-owned temporary data under the configured TMPDIR, within
	// the directory whose process and cleanup state the Runner controls.
	env = append(env, "TMPDIR="+toolTmp)

	if err := verifyListing(ctx, opts, env, report, target, pattern); err != nil {
		return err
	}

	setup, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	id, err := initCluster(setup, work, opts.pgBin, env, report)
	if err != nil {
		return err
	}
	if err := setup.Err(); err != nil {
		return err
	}
	server, err = startCluster(work, opts.pgBin, env, id)
	if err != nil {
		return err
	}
	if err := server.waitReady(setup); err != nil {
		return err
	}

	encoded, err := json.Marshal(id)
	if err != nil {
		return errors.New("encode private PostgreSQL identity")
	}
	raw := id.URL(id.Database)
	admission, err := pgtest.Admit(raw, string(encoded))
	if err != nil {
		return fmt.Errorf("offline admission: %w", err)
	}
	before, err := databases(setup, admission, raw)
	if err != nil {
		return errors.New("private PostgreSQL identity or initial database inventory failed")
	}
	report.InitialDatabases = before
	report.SocketOnly = true
	report.IdentityMatched = true
	report.SystemID = id.SystemID
	report.ClusterMarker = id.Marker
	report.Socket = socketPath(id)
	report.Admitted = time.Now().UnixNano()
	report.TestCommand = testCommand(target, pattern, opts.timeout.String(), opts.race)
	if opts.coverage != "" {
		if !strings.HasSuffix(opts.receipt, ".json") {
			return errCoverage
		}
		if err := writeReceipt(observationPath(opts.receipt), report.admission()); err != nil {
			return err
		}
	}
	cancel()

	testEnv := append(env, "DB_URL="+raw, pgtest.ModeEnv+"="+pgtest.Isolated, pgtest.IdentityEnv+"="+string(encoded), pgtest.MailpitEnv+"="+opts.mailpit)
	testCtx, cancelTests := context.WithTimeout(ctx, opts.timeout)
	testErr := runTests(testCtx, opts, target, pattern, testEnv, admission, report)
	cancelTests()
	if !report.processesReaped() {
		return errors.Join(testErr, errors.New("cannot take final inventory while process ownership is uncertain"))
	}

	check, cancelCheck := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelCheck()
	after, err := databases(check, admission, raw)
	if err != nil {
		return errors.Join(testErr, errors.New("final private PostgreSQL identity or database inventory failed"))
	}
	report.FinalDatabases = after
	report.Inventoried = time.Now().UnixNano()
	report.DatabaseCheck = true
	for _, name := range after {
		if !slices.Contains(before, name) {
			report.ResidualDatabases++
		}
	}
	if !slices.Equal(before, after) {
		testErr = errors.Join(testErr, errors.New("private PostgreSQL database inventory changed"))
	}
	return testErr
}

func verifyListing(ctx context.Context, opts options, env []string, report *receipt, target, pattern string) error {
	filter, want := suites[opts.suite].listing(pattern, report.ExpectedTests)
	listCtx, cancelList := context.WithTimeout(ctx, opts.timeout)
	args := []string{"test", "-buildvcs=false", "-list", filter}
	if opts.race {
		args = append(args, "-race")
	}
	listed, err := runTool(listCtx, env, report, "list_tests", "go", append(args, target)...)
	cancelList()
	if err != nil {
		return errors.New("could not list Go tests before private cluster startup")
	}
	var names []string
	for line := range strings.SplitSeq(string(listed), "\n") {
		if strings.HasPrefix(line, "Test") {
			names = append(names, line)
		}
	}
	slices.Sort(names)
	if !slices.Equal(want, names) {
		return errors.New("requested Go tests do not match the package listing")
	}
	return nil
}

func cleanupWork(work string, report *receipt) error {
	if !report.processesReaped() {
		report.RetainedWork = work
		return errors.New("task process exit or output closure could not be verified")
	}
	if report.RetainedWork != "" {
		return nil
	}
	err := os.RemoveAll(work)
	report.WorkRemoved = err == nil
	if err != nil {
		report.RetainedWork = work
		return fmt.Errorf("remove task directory: %w", err)
	}
	return nil
}

func privateEnv(environment []string) []string {
	result := make([]string, 0, len(environment))
	for _, entry := range environment {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "PG") || strings.HasPrefix(key, "GOALERT_") ||
			key == "DB_URL" || key == "DBURL" || key == "DATABASE_URL" || key == "HUMAN_SESSION_SCHEMA_OUT" || strings.HasPrefix(key, "MS_ONCALL_") || key == "SKIP_TO" || key == "GOFLAGS" || key == "GOENV" || key == "GOWORK" {
			continue
		}
		result = append(result, entry)
	}
	return append(result, "GOENV=off", "GOWORK=off")
}

func runTool(ctx context.Context, env []string, report *receipt, name, executable string, args ...string) ([]byte, error) {
	process, status, err := runCommand(ctx, env, executable, args...)
	report.Processes[name] = status
	return process.stdout(), err
}

func checkTools(ctx context.Context, opts options, env []string, report *receipt) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if !filepath.IsAbs(opts.pgBin) || !filepath.IsAbs(opts.mailpit) {
		return errors.New("provide absolute -pg-bin and -mailpit paths")
	}
	for _, name := range []string{"initdb", "postgres", "pg_ctl", "pg_controldata"} {
		out, err := runTool(ctx, env, report, name+"_version", filepath.Join(opts.pgBin, name), "--version")
		if err != nil || strings.TrimSpace(string(out)) != name+" (PostgreSQL) "+postgresVersion {
			return fmt.Errorf("%s must be PostgreSQL %s", name, postgresVersion)
		}
	}
	report.PostgreSQLVersion = postgresVersion
	lock, err := os.ReadFile("mailpit.version")
	if err != nil || strings.TrimSpace(string(lock)) == "" {
		return errors.New("run from the Core root with mailpit.version")
	}
	mailpitVersion := strings.TrimSpace(string(lock))
	out, err := runTool(ctx, env, report, "mailpit_version", opts.mailpit, "version", "--no-release-check")
	first, _, _ := strings.Cut(string(out), "\n")
	if err != nil || !slices.Contains(strings.Fields(first), "v"+mailpitVersion) {
		return fmt.Errorf("expected Mailpit %s", mailpitVersion)
	}
	report.MailpitVersion = mailpitVersion
	if _, err := runTool(ctx, env, report, "go_version", "go", "version"); err != nil {
		return errors.New("missing Go toolchain")
	}
	return nil
}

var osRole = regexp.MustCompile(`^[-a-zA-Z0-9_.]+$`)
var controlID = regexp.MustCompile(`(?m)^Database system identifier:[ \t]+([0-9]+)$`)

func initCluster(ctx context.Context, work, bin string, env []string, report *receipt) (pgtest.Identity, error) {
	owner, err := user.Current()
	if err != nil || os.Geteuid() == 0 || !osRole.MatchString(owner.Username) {
		return pgtest.Identity{}, errors.New("run as an unprivileged user with a PostgreSQL peer mapping-compatible name")
	}
	var marker [16]byte
	if _, err := rand.Read(marker[:]); err != nil {
		return pgtest.Identity{}, errors.New("generate private PostgreSQL task marker")
	}
	id := pgtest.Identity{
		User: testRole, Database: initialDB, SocketDir: filepath.Join(work, "s"), Port: socketPort,
		Marker: "pgtest_" + hex.EncodeToString(marker[:]),
	}
	socketPath := socketPath(id)
	if len(socketPath) >= 104 {
		return pgtest.Identity{}, errors.New("TMPDIR is too long for a private PostgreSQL Unix socket")
	}
	if err := os.Mkdir(id.SocketDir, 0700); err != nil {
		return pgtest.Identity{}, fmt.Errorf("create private socket directory: %w", err)
	}
	data := filepath.Join(work, "data")
	_, err = runTool(ctx, env, report, "initdb", filepath.Join(bin, "initdb"), "-D", data, "--username="+testRole,
		"--auth-local=peer", "--auth-host=reject", "--no-locale", "--encoding=UTF8", "--no-sync")
	if err != nil {
		return pgtest.Identity{}, fmt.Errorf("initialize private PostgreSQL: %w", err)
	}
	if err := os.WriteFile(filepath.Join(data, "pg_hba.conf"), []byte("local all "+testRole+" peer map=pgtest\n"), 0600); err != nil {
		return pgtest.Identity{}, fmt.Errorf("write private peer policy: %w", err)
	}
	peer := "pgtest " + owner.Username + " " + testRole + "\n"
	if err := os.WriteFile(filepath.Join(data, "pg_ident.conf"), []byte(peer), 0600); err != nil {
		return pgtest.Identity{}, fmt.Errorf("write private peer map: %w", err)
	}
	out, err := runTool(ctx, append(slices.Clone(env), "LC_ALL=C"), report, "pg_controldata", filepath.Join(bin, "pg_controldata"), data)
	match := controlID.FindStringSubmatch(string(out))
	if err != nil || len(match) != 2 {
		return pgtest.Identity{}, errors.New("read private cluster system identifier")
	}
	id.SystemID = match[1]
	return id, nil
}

func socketPath(id pgtest.Identity) string {
	return filepath.Join(id.SocketDir, ".s.PGSQL."+strconv.Itoa(int(id.Port)))
}

type postmaster struct {
	*ownedProcess
	data string
	sock string
}

func startCluster(work, bin string, env []string, id pgtest.Identity) (*postmaster, error) {
	server := &postmaster{data: filepath.Join(work, "data"), sock: socketPath(id)}
	var err error
	server.ownedProcess, err = startProcess(env, filepath.Join(bin, "postgres"), "-D", server.data, "-k", id.SocketDir, "-p", strconv.Itoa(int(id.Port)),
		"-c", "listen_addresses=", "-c", "unix_socket_permissions=0700", "-c", "cluster_name="+id.Marker,
		"-c", "statement_timeout=35000", "-c", "lock_timeout=5000", "-c", "logging_collector=off",
		"-c", "log_min_error_statement=panic", "-c", "log_error_verbosity=terse")
	if err != nil {
		return nil, fmt.Errorf("start private PostgreSQL: %w", err)
	}
	return server, nil
}

func (p *postmaster) waitReady(ctx context.Context) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for private PostgreSQL socket: %w", ctx.Err())
		case <-p.done:
			return fmt.Errorf("private PostgreSQL exited before readiness (%v)", p.err)
		case <-ticker.C:
			// The last line of postmaster.pid is 'ready' after the server has
			// opened its listener and can accept connections. No probe dials.
			raw, err := os.ReadFile(filepath.Join(p.data, "postmaster.pid"))
			socket, sockErr := os.Lstat(p.sock)
			if err == nil && strings.HasSuffix(strings.TrimSpace(string(raw)), "\nready") &&
				sockErr == nil && socket.Mode()&os.ModeSocket != 0 {
				return nil
			}
		}
	}
}

func (p *postmaster) socketRemoved() bool {
	for _, path := range []string{p.sock, p.sock + ".lock", filepath.Join(p.data, "postmaster.pid")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func (p *postmaster) stop() (processReceipt, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	// SIGINT is PostgreSQL's fast shutdown. Signal the supervised child
	// directly; no PID read from data files and no network control connection.
	var signalErr error
	select {
	case <-p.done:
	default:
		signalErr = p.cmd.Process.Signal(os.Interrupt)
		if errors.Is(signalErr, os.ErrProcessDone) {
			signalErr = nil
		}
	}
	status, err := p.finish(ctx)
	return status, errors.Join(signalErr, err)
}

func databases(ctx context.Context, admission *pgtest.Admission, raw string) (names []string, err error) {
	conn, err := admission.Connect(ctx, raw, admission.Database())
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, conn.Close(ctx)) }()
	rows, err := conn.Query(ctx, "SELECT datname::text FROM pg_catalog.pg_database ORDER BY datname")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func testCommand(target, pattern, timeout string, race bool) []string {
	args := []string{"go", "test", "-json", "-buildvcs=false", "-count=1", "-timeout", timeout, "-run", pattern}
	if race {
		args = append(args, "-race")
	}
	return append(args, target)
}

func runTests(ctx context.Context, opts options, target, pattern string, env []string, admission *pgtest.Admission, report *receipt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	packageDir, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	packageDir, err = filepath.EvalSymlinks(packageDir)
	if err != nil {
		return err
	}
	report.GoStart = time.Now().UnixNano()
	process, err := startProcess(env, report.TestCommand[0], report.TestCommand[1:]...)
	if err != nil {
		return err
	}
	grant, grantErr := admission.PublishRun(pattern, packageDir, process.cmd.Process.Pid)
	finishCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if grantErr != nil {
		cancel()
	}
	status, runErr := process.finish(finishCtx)
	report.GoEnd = time.Now().UnixNano()
	if grant != nil {
		runErr = errors.Join(runErr, grant.Close())
	}
	report.Processes["go_test"] = status
	report.TestsStarted = status.Started
	report.TestProcessesGone = status.GroupGone
	report.TestExitCode = status.ExitCode
	report.testOutput = process.stdout()
	report.testStderr = process.output[1].buffer.Bytes()
	report.EventsDigest, _ = eventDigest(report.testOutput)
	if !report.containsEvents(report.testOutput) {
		runErr = errors.Join(runErr, errors.New("invalid Go event window"))
		report.invalidStream = true
	}
	parseErr := parseTestResults(report.testOutput, "github.com/target/goalert/"+strings.TrimPrefix(target, "./"), report)
	return errors.Join(grantErr, runErr, parseErr)
}
