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
`schedule-target-native` name the admitted historical fixture tests. Their
variable-name subtests must report a successful terminal result.

Use `-suite usersessioncompat -run all` for the signed session compatibility
package, or select a single case such as `-run TestUserSessionCompatUIContract`.
Both this suite and `harness` own their entire package. The Runner compares
the complete top-level listing to the manifest even for a single selection.
Other suites compare the selected top-level names. Discovery uses the same
race setting as execution and runs without PostgreSQL settings. The exact
subtests of fixed suites are checked during execution, including when the
same test is selected through package discovery. For dynamic tests
the Runner can verify only observed descendants. An unentered branch has
no result unless its name is explicitly required by the manifest.

Use `legacy-migration` for older tests in `./migrate` and `legacy-smoke` for
additional tests in `./test/smoke`. Both require exact top-level names or an
anchored list of literal top-level names. The Runner verifies these names
against the selected package's test listing with PostgreSQL configuration
removed, before initializing a cluster. Subtest filters and general regular
expressions are rejected. Select `TestFullMigrationCampaign` in `legacy-smoke`
for the historical snapshot comparison.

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

Ordinary Go can pass a parent while every database subtest skips. Compare a
single ordinary run with the corresponding private receipts using jq 1.6 or
later. For example, after saving the session suite receipt:

```sh
go test -json -count=1 ./test/usersessioncompat > "$task_root/ordinary.jsonl"
jq -nr --slurpfile ordinary "$task_root/ordinary.jsonl" \
  -f devtools/pgtest/coverage.jq "$task_root/sessions.json"
```

The TSV reports one row per supplied private top-level selection. Supply
non-overlapping receipts from the same source revision. Compare those names
with the planned inventory separately. `PASS_WITH_SKIPS` flags an ordinary
pass with skipped descendants. No ordinary result proves database coverage.
The report reads both successful and failed runs and its exit code describes
report generation only. Keep the original receipts, test exit codes and
logs. Use private storage and sanitized output for retained evidence.

On backend errors the Harness records a local event number, the lifecycle
phase at emission, the compiled logging site and an allowlisted error class.
Match the number within the same Harness instance. A callback or background
job can overlap a test action or shutdown. The phase alone does not identify
the cause. Projected errors can have class `unknown`. The watcher retains
its original failure and expectation checks.

## Connection and cleanup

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
used for the lock, history and SQL. Up, Down and version checks also use
that connector on retry. A derived URI is an address description. Use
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
