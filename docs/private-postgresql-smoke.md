# Private PostgreSQL smoke tests

Run authorized database tests on Linux from the Core checkout under the
effective [workspace procedure](isolated-workspace-initialization.md). The
Runner requires an absolute `TMPDIR` pointing to an existing writable
directory. Use the configured location or an authorized location for the
Runner if none is configured. Keep inherited Go cache and work-directory
settings. Use an approved task-owned directory for runner artifacts and
receipts. Use PostgreSQL 17.11 and the version in `mailpit.version`. Reuse
trusted Mailpit at that verified version if available. To prepare it locally,
use a trusted source and the verified version.

```sh
go tool gettool -t mailpit -v "$(cat mailpit.version)" \
  -c "$task_root/tool-cache" -o "$task_root/tools/mailpit"
```

The runner checks `initdb`, `postgres`, `pg_ctl`, `pg_controldata`, the Go
toolchain and Mailpit (`version --no-release-check`). PostgreSQL runs as an
unprivileged user and the private cluster uses a Unix socket with TCP disabled.
Other authorized local test servers must listen on loopback only.

```sh
go build -buildvcs=false -o "$task_root/pgtest" ./devtools/pgtest/cmd/pgtest
"$task_root/pgtest" \
  -pg-bin /usr/pgsql-17/bin -mailpit "$task_root/tools/mailpit" \
  -run '^TestGraphQLAlertOrganizationCreateAndDedup$' \
  -receipt "$task_root/pgtest-single.json"
```

For a batch, pass an anchored list of literal names, for example
`'^(TestAlertMetadata|TestMigrations)$'`. An exact top-level name and the
literal `all` are also supported. The versioned manifest in `devtools/pgtest/cmd/pgtest/selection.go` defines
the existing suites and their required subtests. Use `-suite harness` for
synthetic Harness coverage and `-suite rotation-temporary-schedule` for those
business cases. The additional suites `legacy-app`, `executioncontext`,
`organization`, `rotation-manager`, `status-manager`, `graphql-audit`, and
`schedule-target-native` name the admitted historical fixture tests. Variable subtests outside
Smoke and Migration must finish successfully. This check cannot establish
completeness of unnamed branches in those other packages.

Use `-suite usersessioncompat -run all` for the signed session compatibility
package, or select a single case such as `-run TestUserSessionCompatUIContract`.
Both this suite and `harness` own their entire package. The Runner compares
the complete top-level listing to the manifest even for a single selection.
Other suites compare the selected top-level names. Discovery uses the same
race setting as execution and runs without PostgreSQL settings. The exact
subtests of fixed suites are checked during execution, including when the
same test is selected through package discovery. The finite matrices in
`scenarios.go`, `cases_smoke.go`, `cases_migration.go` and `witnesses.go` cover signed authority, organization and contact ownership,
key and session lifecycles, deletion and transaction outcomes, notification
response, and concurrency. Each dimension describes a real subtest level.
A literal slash in a label introduces no implicit parent. Extend the manifest
alongside changes to these test tables. Keep required assertions inside
the named cases. A terminal event alone cannot prove the internal contents
of an assertion. Smoke and Migration reject unregistered descendants,
including under newly discovered roots. The migration campaign requires
one real subtest per embedded migration, in canonical order starting from
an empty database. Each subtest checks the prefix, advances one step, and
compares typed rows and catalog objects after repeat and refusal requests.
A completion attribute follows those assertions. The root verifies the tail,
an independent fresh database and the checked-in schema. Private
execution removes `SKIP_TO`. The enabled-mode Calendar and Labels fixtures
remain disabled. Their skips are recorded as failures of private coverage.

The privacy, pagination, delete-header and final expiry checks emit
`pgtest.checked` attributes after specific assertions. Missing, duplicated
or inconsistent observations invalidate a passing event stream. Review the
expected values with changes to the underlying fixtures. This provides
evidence for the named checks only.

Use `legacy-migration` for older tests in `./migrate` and `legacy-smoke` for
additional tests in `./test/smoke`. Both require exact top-level names or an
anchored list of literal top-level names. The Runner verifies these names
against the selected package's test listing with PostgreSQL configuration
removed, before initializing a cluster. Subtest filters and general regular
expressions are rejected. Select `TestFullMigrationCampaign` in `legacy-smoke`
for the continuous forward chain. Select `TestForwardLegacyRoots` separately
for historical roots, channel deduplication and atomic rejection at the
organization ownership boundary.

A run requires `-receipt` with an absolute path to a new file. The receipt
contains the effective command, expected selection, per-case results including
`NOT RUN`, Go exit code, inventory and resource outcomes. Every expected
case and the package must pass. Any skip, unexpected result, incomplete
output, process or cleanup error, or receipt delivery failure makes the
command fail. Go JSON events and diagnostics are forwarded to standard output
and error respectively after the command is reaped, with a bounded
forwarding window.

### Interpreting results

`test_events` records selected cases and admitted descendants. A case with no
start event is `NOT RUN`, including a required child blocked by parent setup.
A started case without a terminal event is `INCOMPLETE`. The Go `skip` event
alone produces `SKIP`. All three fail the private run. `top_level` and
`subtests` count these results separately. Unexpected names are reported
separately and fail the run. Check the original events to distinguish a
failed assertion from a parent propagating a child failure.

`execution` covers the selection, process result and Go events. `cleanup`
covers Runner resources, including the database inventory. Application and
fixture cleanup failures are Go test failures even when the Runner successfully
removes the private cluster. Require a zero Runner exit **and** a new receipt
with `status: PASS`. Keep failed attempts separate from reruns.

### Full package comparison

Ordinary Go can pass a parent while every database subtest skips. The
comparison covers the complete `legacy-smoke` and `legacy-migration`
inventories together. Smaller runs still use the individual receipt gate.
Build one Runner with the command above. Use a new private directory outside
the checkout. Keep the checkout, embeds, Go toolchain and executable frozen
through comparison. Run this from the Core root.

```sh
runner="$task_root/pgtest"
dir="$task_root/comparison"
mkdir -m 700 "$dir"
capture_run() {
  name=$1
  shift
  code=0
  "$@" >"$dir/$name.log" 2>"$task_root/$name.stderr" || code=$?
  printf '%s\n' "$code" >"$dir/$name.exit"
  return "$code"
}
capture_run ordinary "$runner" -ordinary -timeout 20m -coverage "$dir"
```

The ordinary command discovers both packages and runs
`go test -json -count=1 ./...` without private database settings.
Require success and preserve the new `plan.json` and its digest. Partition
each sorted list in `.Tests` into disjoint batches. Use a unique simple
filename stem per batch. For example, for one such batch:

```sh
capture_run "$batch" "$runner" -coverage "$dir" -suite "$suite" \
  -run "$selection" -timeout 20m -receipt "$dir/$batch.json" \
  -pg-bin "$pg_bin" -mailpit "$mailpit"
```

Preserve failures and continue the other planned batches. Keep retries
separate. Store only the plan, paired logs and exit files, private
receipts and their pre-execution `.instance` admission records in this directory. Protect the original process evidence. Use
approved output redaction when capturing logs. Preserve every event and
its Time, Package, Test, Action, Key and Value exactly. The comparison ignores Output
payloads and elapsed durations. Never merge stderr into these JSON streams.

```sh
"$runner" -compare -coverage "$dir" >"$task_root/comparison.json" &&
  jq -sr -f devtools/pgtest/coverage.jq "$task_root/comparison.json"
```

The Go command repeats package discovery and rebuilds the Runner. It checks
the original Git HEAD and tree, tracked and new files, local Go inputs
including recursive embeds, run identity, versions, expected commands, exit
codes, full selection, event digests, lifecycle replay, receipt consistency
and cleanup. An identical checkout with a single clean commit on top of the
recorded parent is also eligible for replay. Clusters, markers, work paths
and socket paths must be distinct across batches. Independent batches can
overlap. Keep the actual outer command, live instance checks, timestamps
and exit records separately. The verifier checks the recorded time windows
and rejects duplicate, extra or missing batches. The trust
boundary is a locally controlled run and unmodified evidence. Digests
detect mismatches and do not authenticate an author. Verify the reviewed
patch and built Runner separately. A successful comparison may include
failed or skipped tests. Inspect every result column and the original
receipts. Only the Go verifier produces a checked comparison. The jq
formatter displays one such document and has no execution authority.
`PASS_WITH_SKIPS` counts all ordinary skipped descendants once.

The Harness captures an event number, lifecycle phase, compiled call site,
context status and bounded error category at emission. It projects the
original slog source before conversion. A text-only upstream error cannot
establish typed cancellation. The existing pipe consumer writes diagnostics.
The reader consumes each error ID once, checking the generation, level,
phase and serialized record. Expectations apply to later emissions in the
same generation and phase. A malformed stream, an undelivered error or
a missing expectation at drain fails validation. The two
key fixtures explicitly keep notification checks active through a successful
RiverUI job count refresh after the normal quiet period. This signal depends
on the pinned RiverUI debug event. A missing event times out the check.
Both fixtures wait for the first startup scan before pausing. The expiry
test checks each resumed generation and reconciles every delivery job,
including the two reminders removed by deletion and retention. After the
last producer exits it checks the original jobs and reminder identities in
one snapshot, all consumed mail and any remaining mock provider activity.

## Connection and cleanup

Harness shutdown budgets report failures while retaining ownership until
the actual callbacks exit. `StopProducers` completes the live checks, joins
trigger requests, application shutdown and Run, closes mock HTTP and
workers, and drains the log. `Close` then releases the observation resources,
pools and database. Both the package timeout and the Runner process group
limit unrecoverable stalls. Unverified process exit or inherited pipe
ownership prevents the Runner from taking a final inventory or stopping
the private server. Treat retained resources as requiring investigation.

The runner creates a unique directory under the configured `TMPDIR` and starts
one PostgreSQL cluster using a mode-0700 socket directory and peer
authentication. Test child temporary files use a subdirectory of that task
root. The Go cache and Go work-directory settings remain inherited. The runner
disables TCP and creates the synthetic peer-mapped
`goalert_pgtest` role during initialization. It reads the system identifier
from local control data and assigns a random cluster marker before startup.
The runner compares both against the instance reached on the admitted socket
before launching Go tests. Each external tool and the test command have a
supervised process group. PostgreSQL receives a fast-shutdown signal directly
from its supervisor. The runner verifies its exit and the removal of socket,
lock and PID files. It retains the cluster directory if process exit, inherited
output closure or shutdown cannot be verified. The default run performs no
database dump. The bounded Migration Smoke reads catalog metadata and copies
only one synthetic fixture table inside its disposable database.

The Runner holds a record lock for the exact Go test process group, package, and selection
in the private socket directory. Fixtures require the live grant, matching
target and socket identity. They check that the Runner process owns the lock
and supervises the Go test command. They validate the effective selection and
recheck the grant and socket at dial time. This is an execution boundary
against inherited configuration, stale runs and mismatched test processes.
The invoking operating-system account and its tools are trusted.

The harness validates the URL shape and exact parameters before calling pgx
v5.10.0. The effective configuration must contain one explicit Unix socket,
port, role and database, with no fallbacks. The Runner removes inherited
PostgreSQL settings and legacy opt-ins. The harness rejects `PG*` settings
before parsing. The URL uses an empty passfile path and requires
peer-compatible startup without password authentication. pgx may check
default TLS path metadata while constructing defaults. It opens neither their
contents nor the user's passfile or service file in the admitted path.

Harness connections check the socket inode before dialing and verify cluster
identity before handing out each physical SQL session. This applies to the
maintenance connection, direct pgx and database/sql consumers, pgmocktime,
the application pool, and the Snapshot pool, including newly created or
replacement sessions. The migration connector opens the guarded session
used for the lock, history and SQL. Up and version checks also use
that connector on retry. Down returns a retirement error without dialing. A derived URI is an address description. Use
the Harness connection, configuration or pool helpers when consuming it.
The test process uses fixed PostgreSQL settings and explicit Go test flags.

## Developer and CI entry points

Ordinary Go test batches skip PostgreSQL fixtures. An explicitly selected
database test or an obsolete PostgreSQL opt-in without a valid Runner grant
fails before opening a connection. Inherited `DB_URL` alone cannot select an
integration test. No database endpoint is selected by default.

For ordinary validation, isolate the command environment from PostgreSQL
settings, test opt-ins, and inherited Go test flags. Keep the approved cache,
temporary directories, proxy and TLS settings. For database validation,
provide the Runner with its verified binaries and a new absolute receipt path.

`make smoketest` uses the Runner and requires `PGTEST_PG_BIN`,
`PGTEST_MAILPIT`, `PGTEST_RUN`, and `PGTEST_RECEIPT`. Set `PGTEST_SUITE` for
a suite other than `smoke`. `make test-migrations` uses the full historical
migration comparison with the same tool and receipt settings. The bounded
Migration Smoke remains `-suite smoke -run TestMigrations`.

Fixture-created databases are derived from the admitted socket, port, and
role. Their database names and catalog identities are verified, and cleanup
uses only the fixture's confirmed allocation. Runner inventory comparison
checks for leftovers even when the selected test reports failure.
