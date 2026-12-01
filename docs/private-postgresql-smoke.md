# Private PostgreSQL smoke tests

Run from the Core root after completing the workspace preservation and
temporary-directory/cache preflight. Use PostgreSQL 17.11 and the Mailpit
version in `mailpit.version`. Use the existing locked-tool preparation in the
[isolated workspace guide](isolated-workspace-initialization.md). The runner
checks `initdb`, `postgres`, `pg_ctl`, `pg_controldata`, the Go toolchain,
and the installed Mailpit version with `version --no-release-check`.
PostgreSQL runs as an unprivileged user.

```sh
go build -buildvcs=false -o "$task_root/pgtest" ./devtools/pgtest/cmd/pgtest
"$task_root/pgtest" \
  -pg-bin /usr/pgsql-17/bin -mailpit "$task_root/tools/mailpit" \
  -run '^TestGraphQLAlertOrganizationCreateAndDedup$' \
  -receipt "$task_root/pgtest-single.json"
```

For a batch, pass an anchored list of literal names, for example
`'^(TestAlertMetadata|TestMigrations)$'`. An exact top-level name and the
literal `all` are also supported. The versioned manifest in
`devtools/pgtest/cmd/pgtest/selection.go` defines the allowed top-level
tests and their required subtests for each suite. An unknown name, general
regular expression, subtest filter or unsupported suite is rejected before
setup. The smoke suite includes the bounded `TestMigrations` lifecycle,
both GraphQL Alert tests, Alert Metadata, Schedule Favorites, and Webhook
Durable Retry After Restart. Use `-suite harness` for the synthetic
Harness suite. Use `-suite rotation-temporary-schedule` for the Rotation and
Temporary Schedule business tests and their adjacent regressions. Other smoke
cases and independent database packages have their own entry points.

A run requires `-receipt` with an absolute path to a new file. The receipt
contains the effective command, expected selection, per-case results including
`NOT RUN`, Go exit code, inventory and resource outcomes. Every expected
case and the package must pass. Any skip, unexpected result, incomplete
output, process or cleanup error, or receipt delivery failure makes the
command fail. Go JSON events and diagnostics are forwarded to standard output
and error respectively after the command is reaped, with a bounded
forwarding window.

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

The harness independently requires the mode, URL, and runner identity. It
validates the URL shape and exact parameters before calling pgx v5.10.0.
The effective configuration must contain one explicit Unix socket, port,
role and database, with no fallbacks. The runner removes inherited PostgreSQL
variables from the private run. The harness rejects them before parsing.
The URL uses an empty passfile path and demands peer-compatible startup
without password authentication. pgx can check the existence of default TLS
paths while constructing defaults. The admitted Unix-socket parse opens
neither their contents nor a user's passfile or service file.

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

Existing developer and CI smoke entry points continue to use their configured
PostgreSQL URL and driver settings. The historical localhost default remains
available when `DB_URL` and the isolation settings are absent. These entry
points support legal TCP, credentials, TLS, query parameters and existing
database-name derivation. All entry points reject malformed PostgreSQL URLs,
including the single-slash form. An explicit isolation setting requires the
complete private configuration. The legacy Migration campaign retains its
existing full comparison. For the offline Harness suite, the existing
`GOALERT_PGTEST_MAILPIT` setting can explicitly select a verified tool by
absolute path, including for legacy Startup Safety fixtures.

Use the runner for Codex private PostgreSQL work. Extend and review the
versioned runner when an additional test suite or fixture needs admission.
