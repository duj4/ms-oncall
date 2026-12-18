# Canonical migration history

`history.json` is the reviewed source of truth for migration execution order and
provenance. The migration runner does not derive execution order from directory
or filename sorting. Each bundle declares its first canonical position, source
binding, adaptation evidence, and exact dependency on the preceding bundle. Its
ordered entry list expands deterministically into per-migration positions and
predecessors.

## Forward-only execution

Use `goalert migrate` for the latest version or specify a single canonical
name with `--up`. An explicit empty argument is invalid. Schema downgrade APIs
and command-line options have been removed. Historical Down sections remain
immutable source material for inspection only. New migrations contain only
an Up section.

Up checks the complete embedded plan, locks a dedicated session, validates
the ledger prefix and checks known residuals before writing. It requires
the public schema, with no temporary shadow objects. Repeating the current
target is a validated no-op. An earlier target returns `ErrLowerTarget`.
A transaction failure rolls back that step. Previous commits remain in place.
Inspect both ledgers and the actual database after interruption, an uncertain
commit, or a nontransactional failure. The checks below cover known conflicts
and do not detect arbitrary drift. Stop on inconsistency and preserve the
database for recovery. Never edit the ledgers to force a retry. Use an
independent, approved recovery procedure for a restore. Developer resets are
only for disposable databases.

### Isolate the migration window before starting

For each database, inventory active migration sessions and queued callers,
including advisory lock waiters. Suspend automatic restarts, deployment
hooks, background jobs, manual CLI invocations and other migration entry
points. Prevent external schema changes throughout the window. Confirm
that existing operations have drained and no waiter can take over when the
current session exits. Verify the controls before admitting a single caller.
Keep them in force through verification or recovery.

The session advisory lock serializes cooperating callers. It does not stop
ordinary writes or prevent a queued caller from continuing on disconnect.
At 215 and 216 concurrent builds run outside the registration transaction.
Short target table locks conflict with some index operations but can allow
renames. The runner checks index bindings before recording and again after
the insert returns, using a new statement snapshot. A visible mismatch
aborts registration. A change after the last snapshot can still escape
detection before commit. Operators must maintain isolation.

### Stop writes and establish the recovery point

1. On an error, cancellation or lost connection, fence writes to **each**
   affected database. Pause restarts, replicas of the application, workers,
   scheduled jobs, deployment hooks, CLI migrations, schema maintenance and
   traffic routing changes. Restrict access to the recovery operator. Confirm
   the original session and in-flight transactions have ended or been
   accounted for. Recheck the queue and block all waiting callers from
   continuing automatically. Keep the database isolated if any entry
   point is uncontrolled.
2. Preserve the original database and backups. Record the database and server
   identities, build and manifest digests, requested target, time window,
   last confirmed step, SQLSTATE, relevant server logs and active transactions.
   Keep snapshots, evidence and any sensitive details in restricted storage.
   A returned count measures confirmations. Even zero can accompany a commit.
3. Use a **new**, independently authenticated read-only session on the correct
   database after the old session exits. Compare `public.gorp_migrations`
   (IDs and timestamps) with a contiguous prefix of the trusted manifest.
   From the provenance foundation at 275, require one matching
   `public.ms_oncall_migration_provenance` row per applied ID, including
   position, source, digest, predecessor, origin and timestamp. Check earlier
   prefixes for unexpected provenance. Never infer completion from a maximum
   position or row count alone.
4. Compare the affected schema and data with a known-good prefix, including
   defaults, sequence ownership, keys, constraints, trigger bindings,
   UPDATE column coverage and function definitions. Inspect enum labels in order.
   For concurrent builds inspect `pg_index`, the target relation, method,
   keys, predicates and expression. Require valid, ready and live indexes.
   Reconcile affected business identities, counts, references, queue
   ownership, module versions and applicable append-only audit records
   with pre-failure evidence.
   Investigate sequence advances separately. They can survive rollback.

### Decide whether to resume

| Observed state | Required decision while fenced |
| --- | --- |
| A failed transactional step rolled back | Verify prior commits, absence of this step's effects and a consistent prefix. Correct the cause before authorizing a new forward request. |
| A nontransactional statement or explicit transaction committed without its record | Quarantine even if the SQL has an existence guard. Preserve partial objects and data. Obtain separate approval for a reviewed forward repair or recovery from a verified backup. |
| Commit outcome unknown or inspection failed | Keep the fence. Establish the actual outcome independently. Never use a retry to discover it. |
| Complete commit with a lost response | Verify the full step, both applicable ledgers and absence of unintended later work. After approval, validate the same target as a no-op or advance from the verified prefix. |
| Evidence of a previous cutover or replication | Preserve all copies. Stop applications and migration callers. Have the operator and database administrator establish the authoritative database before considering recovery. |
| Fresh, explicitly disposable test database | Preserve evidence and confirm ownership, scope and absence of unique data before separately authorized reprovisioning. |
| Unique business data or uncertain ownership | Preserve all copies. Require a recovery plan, tested backup and explicit approval. Validate any restoration in isolation before authorizing a return to service. |

An empty queue at 83 can precede or follow the drain at 84. A no-op index
drop or a rolled-back trigger transaction can leave no distinguishing mark.
Use external evidence to establish what happened. If the prefix and business
state cannot be verified, keep the database isolated. Never edit the ledgers,
drop residual objects to force progress, clear business rows or run archived
Down SQL. Automated checks cover known contradictions. Other drift may go undetected.

Require an authorized approver independent of the operator to review the
evidence and approve recovery. Record the approver, basis, permitted action,
database and scope. The runner does not enforce this approval. Maintain
isolation until all conditions are met. Admit only one controlled migration
caller under the fence, watch each step and stop again on any error. At the
approved target repeat the schema, ledger, business and audit comparisons.
At the tail require successful migration verification and application
readiness checks on each configured database. Check representative reads,
authorization boundaries and controlled writes before restoring traffic,
workers and restart policies. Retain the before and after evidence.

## Position 323 — retire application-managed database switchover

The deployment has one authoritative database. Stop older binaries and fence
writes and DDL for the entire upgrade. A nonempty switchover log, even a
greeting, is outside automatic upgrade support. Preserve it for investigation.
Never truncate the log or reset state to make an upgrade proceed.

Before starting, have the database administrator confirm there are no
external consumers or custom dependencies on the retired objects, including
their indexes and types. Catalog checks and searches for literal names in
stored functions cannot establish the absence of dynamic SQL, indirect
references by numeric identifier or dependencies outside this database.

State first appears at 150. The log and database identifier first appear at
227. Before advancing, require the expected objects, a single idle row and
no recorded activity. Under exclusive table locks, recheck before dropping
only the two tables and their enum with RESTRICT. Both ledger writes and
the drops commit together. The release uses no switchover markers on pool
checkout, connection establishment or reconnect.

The source records the formal Core base and the approved retirement
baseline. Separate subsequent authorization for forward removal of unused
objects is bound by digest in the adaptation evidence. The earlier baseline
alone did not direct their removal.

## Canonical entries

Every entry binds an executable migration ID, its original source identity, and
the SHA-256 digest of the exact embedded SQL bytes. The accepted digest lives in
`history.json`; runtime validation computes the SQL digest only for comparison.
It never regenerates or accepts a checksum from the SQL file itself. Missing,
extra, duplicate, reordered, or modified migrations fail validation before any
database migration is attempted.

Manifest object keys are a strict canonical contract. Every key must use the
exact lowercase spelling documented by `history.json`; exact duplicates,
case-folded aliases, and unknown fields at the manifest, bundle, source,
dependency, and migration-entry levels are rejected before typed decoding or
database planning. A later JSON value can therefore never override an earlier
logical field through `encoding/json` case-insensitive field matching.

Existing accepted entries, source bindings, positions, and checksums are
append-only. A future adopted GoAlert release or MS OnCall forward fix is added
as a new bundle after the current tail, with an exact predecessor binding. An
already applied entry is never inserted ahead of, renumbered within, or edited
in the canonical sequence.

## Source binding without commit self-reference

Upstream bundles bind to the adopted GoAlert release and exact source commit.
The first MS OnCall bundle binds to the exact owner-authorized Project commit
and tree, the exact Core parent commit and tree, the checkpoint identity, and
the migration content checksum. It deliberately does not claim the future Git
commit that introduces itself. The resulting Core commit binds the reviewed
manifest and SQL together after validation, without an impossible attempt to
embed its own commit hash.

Provenance ownership and source kind form a closed compatibility matrix:
`UPSTREAM_GOALERT` uses only `GOALERT_RELEASE`, and `MS_ONCALL` uses only
`MS_ONCALL_CHECKPOINT_BASE`. Both pairings retain complete source metadata;
cross-pairings and unknown kinds fail before migration planning. Durable source
bindings are parsed and checked against the same matrix before the ledger is
accepted.

An MS OnCall adaptation or forward fix of an upstream migration remains owned
by `MS_ONCALL` and is sourced from its owner-authorized
`MS_ONCALL_CHECKPOINT_BASE`; it is not mislabeled as upstream provenance. The
bundle's exact `depends_on` predecessor identifies the adopted upstream
dependency, and the required `adaptation_evidence` states the reviewed
adaptation or forward-fix relationship. Missing dependency or adaptation
evidence fails closed.

## Applied history

`gorp_migrations` remains the execution compatibility record and is never
rewritten during bootstrap. Migration
`20260830195814-ms-oncall-migration-provenance.sql` additively creates
`ms_oncall_migration_provenance`. In the same migration transaction, the runner
records the exact canonical metadata and original `applied_at` value for every
applied migration. `record_origin` describes the observable way that the row
entered this ledger; it does not claim how the migration SQL was historically
executed:

- canonical positions before the explicitly designated
  `provenance_foundation_migration_id` are recorded as
  `PRE_LEDGER_BOOTSTRAP`, because their valid `gorp_migrations` rows necessarily
  exist before the ledger becomes authoritative;
- the designated Foundation position and every later appended canonical entry
  are recorded as `CANONICAL_EXECUTION`, because their provenance is recorded
  while the ledger is authoritative.

This manifest identity is the permanent pre-ledger/post-ledger boundary. It is
not recomputed from the number of rows found at process startup, and appending a
future bundle does not move it. Consequently, an existing GoAlert database and
a fresh canonical install that reach the same pre-Foundation history receive
the same observable origin classification, including after an interrupted
fresh install followed by a successful retry.

After that foundation is applied, the `gorp_migrations` prefix and durable
provenance ledger must agree exactly on identity, position, checksum, source,
predecessor, dependency/adaptation evidence, origin, and applied time. Unknown,
gapped, incorrectly classified, or contradictory state fails closed. The
Foundation DDL, its `gorp_migrations` insert, the complete pre-ledger bootstrap,
and its own provenance row commit in one PostgreSQL transaction. An interruption
before commit therefore leaves none of those Foundation-owned effects; after a
successful commit they are all present. Unsupported durable partial states fail
closed instead of being normalized. Rolling back the Foundation transactionally
drops only its additive ledger and its own `gorp_migrations` row; historical
rows are left unchanged.

`DumpMigrations` exports both the canonical manifest and the SQL files. The SQL
must be applied through this Core migration runner so ledger bootstrap and
per-entry provenance recording remain atomic with `gorp_migrations` updates.

`migrate/schema.sql` is generated with the repository's `make db-schema`
workflow after migration changes. Do not maintain it manually.

This foundation contains no Organization persistence or authorization behavior.

## Canonical positions 282–288: exact GoAlert v0.35.0 release

Bundle `goalert-v0.35.0` appends seven byte-identical upstream release migrations
after immutable accepted positions 1–281. Its source is
`UPSTREAM_GOALERT / GOALERT_RELEASE`, repository
`https://github.com/target/goalert`, release `v0.35.0`, commit
`db9829187a1c1f96a7c57112b74dba54442d7c6b`, with adaptation evidence
`NONE_BYTE_IDENTICAL_TO_ADOPTED_UPSTREAM_RELEASE`.

The bundle depends exactly on position 281, bundle
`ms-oncall-resource-root-organization-ownership-persistence-v1`, migration
`20260910105030-ms-oncall-resource-root-organization-ownership-persistence-v1.sql`,
SHA-256 `a11980ede42e5d9b4d12561f1673865b552d908cb41f6194be37ce6df29e710a`.
Earlier positions, SQL bytes, bundle/source/dependency bindings, and the
`provenance_foundation_migration_id` boundary are unchanged. Upstream timestamps
do not determine their placement in the combined canonical sequence.

| Position | Original and executable identity | SQL SHA-256 |
| ---: | --- | --- |
| 282 | `20251003121427-alert-status-direct-event.sql` | `648f9de6f3ac1d95a075bc70deca41e36f6740a086fa2ff671476230388dae02` |
| 283 | `20251003123243-rotation-direct-event.sql` | `d6a1d203e4cb4642a2e60f84c7cd297c49d9fb95b812ad063a4e7516ccd37d3b` |
| 284 | `20251003130424-signals-direct-event.sql` | `e9ccc1186977d48524d53af6ea519b62d2b35d1f684e17043811dd72017f9b4d` |
| 285 | `20251021155802-fix-queue-name.sql` | `43337a03e5550e5021ef09c56893c7c670e0513bb1dd2ec13a8ded828248b1f6` |
| 286 | `20260624104709-schedule-rotation-ep-labels.sql` | `07546f9c760812aca7914b6ff2c4a84ad8625c66e37f64b9e72d817d1be6c9c6` |
| 287 | `20260814161833-ep-step-multi-ack.sql` | `769e82c803ea88a1ac9ed1cbe1b384d71d8849bb029cb62e4c05bc3675cb3167` |
| 288 | `20260911125511-cm-private.sql` | `23eafcf4a412ca8dc7484706fd7ca24b9de8dcf1b5b5e8e177e7d7d5b1fa027e` |

The C1 release bundle ends at position 288, `20260911125511-cm-private.sql`.
These release bindings describe the isolated C1 Integrated Candidate; they do
not accept v0.35.0 adoption, River correctness, Label
containment, sendSignal authorization, Gateway compatibility, multi-ack
semantics, or Private Contact Method privacy. Those remain separate owner gates.

## Canonical position 289: River correctness forward fix

Bundle `ms-oncall-goalert-v035-river-correctness-v1` appends exactly one migration:
`20260923133000-fix-river-job-guard.sql`, SHA-256
`54113cfb892166b9881942fac80122384b46da1ed71053e03d88d03149ed89b9`.
History contains 289 entries and 289 SQL files. Positions 1–288 retain their
exact identities, SQL bytes, checksums, sources, and dependency/provenance data.

The SQL is byte-identical to the migration introduced by
[target/goalert PR #4570](https://github.com/target/goalert/pull/4570), commit
`c24effbaafc1f286b67f7f5de21bb260eab5fd06`. It is a post-release forward fix,
not part of GoAlert v0.35.0. MS OnCall ports only that commit's isolated delta;
its parent `fc11567c90a7e0c330df0f10af45d9f4294d1cd8` implements separately gated
PR #4574 and is not imported. No semantic SQL adaptation is needed. Provenance
is `MS_ONCALL`, source kind `MS_ONCALL_CHECKPOINT_BASE`; the closed source model
is unchanged and no `GOALERT_COMMIT` kind is introduced.

The checkpoint is **Core GoAlert v0.35.0 PR #4570 River Correctness and Canonical
Migration Position 289 V1**. Source repository is `https://github.com/duj4/ms-oncall`.
It binds to the frozen repaired C1 Core base commit
`67e8edbcaf5accaf3f764c35b6bc9f52861e47f5`, tree
`dfbd1c4c446fe0d4f03f0516a04ccd74fe8167cd`, and accepted Project PR #57
authorization in `https://github.com/duj4/ms-oncall-project`, NORMAL merge commit
`089e6e427b49e63782d55fc4cae26804e2dab347`, tree
`0f953839d869a454fe472afdee263a2bb96df1be`. It does not reference its own future
introducing commit. Project PR #57's publication accounting is unchanged.

The exact dependency is bundle `goalert-v0.35.0`, canonical position 288,
`20260911125511-cm-private.sql`, SHA-256
`23eafcf4a412ca8dc7484706fd7ca24b9de8dcf1b5b5e8e177e7d7d5b1fa027e`.
The manifest's `adaptation_evidence` explicitly identifies post-release PR #4570,
its exact commit, the byte-identical SQL relationship, and non-release provenance.
The permanent provenance-foundation boundary remains position 275, so 289 has
record origin `CANONICAL_EXECUTION`.

On PostgreSQL, transaction-local `set_config(key_name, 'true', TRUE)` leaves an
empty-string session placeholder after commit. Empty string is not NULL, so the
v0.35 `IS NOT NULL` guard incorrectly suppresses later transactions for the same
queue/ID on a reused physical connection. Position 289 tests `= 'true'` instead:
duplicates within one transaction remain guarded, and a later transaction can
enqueue new durable work. The inherited key is queue/ID based; kind and args,
max attempts 25, priority 2, and commit-time `pg_notify` behavior are preserved.
The Alert-status, Rotation, and Signal triggers use this same utility function.
The archived Down text contains the release definition with its known
reused-session defect.

Associated C2 code ports the StatusMgr single-subscription `FOR UPDATE` lookup
without `SKIP LOCKED`, so a locked row cannot look deleted, and sets transaction-local
`lock_timeout = 8000` before the shared processing callback. Lock timeout remains
an error for retryable River jobs. Exclusive processing transactions are unchanged.
PostgreSQL regressions cover release failure at 288, correction at 289 on the same
session, all three actual mutation/trigger paths, duplicate suppression, durable
jobs and notifications, locked-subscription processing, bounded error/retry,
rollback, and lack of session timeout leakage. The canonical lab covers
empty -> 281 -> 288 -> 289, provenance and execution counts, `VerifyAll`,
`VerifyIsLatest`, repeated no-op upgrade, and disposable-database cleanup.

The highest valid claim is a **local, unpublished C2 River-corrected v0.35
Integrated Candidate, in review**. This does not implement C3–C10, complete
v0.35 adoption, solve Background/Engine Organization authority, resume Gateway,
repair UserFavUnset, or establish production readiness. Fresh Independent Core
C2 Review and the remaining owner-controlled gates are still required.

## Canonical position 276: Organization persistence foundation

Bundle `ms-oncall-organization-default-persistence-foundation-v1` appends one
MS OnCall migration at canonical position 276:
`20260901100808-ms-oncall-organization-persistence.sql`, exact SHA-256
`4551270e716d9dd6572dbde7173b6d7a15a3510f11045e770d5f51c80dbfdc5f`.
It binds to Core base commit
`53393ce48da36c2185c36b92ac5393f8658bf7e7`, base tree
`c7bbe26f003a286d9fe162a4313d4d9acff874ec`, and Project authorization commit
`83ce1e292f6db1cbb6d89287a1614fd14cada482`, authorization tree
`1c7950b46e50fdf31eeb2cbaf04c98205237fe68`.

The bundle depends exactly on accepted bundle
`ms-oncall-migration-provenance-history-foundation-v1`, migration
`20260830195814-ms-oncall-migration-provenance.sql`, checksum
`c22fb8e6bd4fe90788d5c0f6b9dd8ecb4cce43658ffa79691311c3846df0db5e`.
Its dependency evidence records that it appends after the accepted Migration
Provenance & Combined History Foundation V1. Its adaptation evidence identifies
the migration as an additive MS OnCall Organization persistence foundation,
not an upstream GoAlert migration. The permanent
`provenance_foundation_migration_id` remains unchanged, so position 276 records
origin `CANONICAL_EXECUTION`.

The migration adds a stable Organization UUID, `NORMAL` / `DEFAULT`
classification, mutable display identity, immutable canonical identity,
`ACTIVE` / `SUSPENDED` / `RETIRED` lifecycle, and non-null creation/update audit
timestamps. A relational one-to-one `normal_organizations` subtype can reference
only a `NORMAL` base and carries an immutable globally unique corporate mapping
key plus a canonical IANA time-zone name. Future operational-owner foreign keys
can target this subtype; this checkpoint adds no such foreign key to a production
operational table.

The distinguished Default Organization is inserted without conflict suppression
using deterministic UUID `296e2656-7221-53fe-bd0a-832d24ccfd03`, canonical
identity `ms-oncall.default`, display identity `Default Organization`, and
lifecycle `ACTIVE`. Database constraints and triggers prevent a second Default,
Default deletion, Default subtype creation, immutable identity/classification
changes, corporate mapping-key changes, and invalid lifecycle transitions.
Supported time-zone writes use Core's existing canonical zone mapping. Store
writes create base/subtype atomically and expose no generic Default creation or
hard-delete method.

All position 276 application objects and trigger targets are explicitly bound
to schema `public`. Each of its three PL/pgSQL trigger functions has exact
function configuration `search_path=pg_catalog, pg_temp`, uses no
`SECURITY DEFINER`, and schema-qualifies every application-object reference.
Consequently neither a caller-controlled schema before `public` nor an implicit
temporary schema can redirect the NormalOrganization audit touch away from
`public.organizations`. The archived Down text also qualifies these names.

Trigger-generated rejections use SQLSTATE `23514` with stable, semantic
constraint identities and structured `public` schema/table/column metadata.
The identities distinguish base UUID, classification, canonical identity, and
creation-time immutability; distinguished Default lifecycle and deletion;
normal lifecycle transitions; NormalOrganization subtype identity and
classification; corporate mapping-key immutability; and the subtype/base
invariant. PostgreSQL tests compare exact SQLSTATE, constraint, schema, table,
column, and datatype metadata for each trigger and declarative invariant, then
verify the transaction rollback and durable state. Store classification is
limited to known constraint identities and preserves the original PostgreSQL
error for diagnostic unwrapping.

Focused validation covers fresh installation, Foundation-only upgrade,
repeat and lower-target refusal at both boundaries, unsupported partial schema state,
deterministic Default bootstrap, relational/immutable constraints, concurrent
mapping-key creation, store lookups and updates, lifecycle transitions, IANA
time-zone canonicalization, canonical provenance origin, and migration smoke
snapshot equivalence. The generated schema is produced twice by `make
db-schema` and must remain byte-identical on the second run.

The highest valid capability claim is: **Organization identity persistence
foundation exists.** This position does not implement UserOrganizationAssignment,
ordinary User selection, Organization authorization/isolation, operational
`organization_id`, GraphQL/API/UI behavior, or Organization-aware Engine work.

## Canonical position 277: UserOrganizationAssignment persistence foundation

Bundle `ms-oncall-user-organization-assignment-persistence-foundation-v1`
appends one MS OnCall migration at canonical position 277:
`20260901220323-ms-oncall-user-organization-assignment-persistence.sql`, exact
SHA-256
`b9bbade729665431c23c74c689aa90f1c0ba484678026b6a6398b649f0e21b8e`.
It binds to Core base commit
`7e698840ee69eb04c84e19830221b4637be435c6`, base tree
`4c2d01c2cdf2785a78d423e0b32258c9b6d7a212`, and Project authorization
publication commit `de12830b9c2da4c4a2d71020cf4374f76cfdb7cf`, authorization
tree `22aa6f10bb7fe3cbea306a250513e48caec50335`.

The bundle depends exactly on accepted bundle
`ms-oncall-organization-default-persistence-foundation-v1`, migration
`20260901100808-ms-oncall-organization-persistence.sql`, checksum
`4551270e716d9dd6572dbde7173b6d7a15a3510f11045e770d5f51c80dbfdc5f`.
Its dependency evidence records that it appends only after the accepted
Organization / NormalOrganization / Default persistence foundation. Positions
1 through 276 remain unchanged, and the permanent provenance-Foundation
boundary remains position 275.

The migration adds at most one explicitly persisted
`UserOrganizationAssignment` row per global User. The row contains an explicit
effective Organization identity and classification; `NULL` never represents
Default. `EXACTLY_ONE` requires an explicit non-NULL subtype identity equal to
the effective Organization and relationally verified by the
`normal_organizations` foreign key, plus `ORG_MEMBER` or `ORG_ADMIN`. `ZERO`
and `MULTIPLE` require the distinguished Default Organization and `NONE`;
their matched counts are respectively zero and greater than one. Assignment
state is limited to `ACTIVE` and `TRANSITIONING`, and a non-nil
pending-transfer identity is valid only while `TRANSITIONING`.

Required authoritative evaluation evidence consists of a finite timestamp,
non-blank source/config version, matched count, and non-zero 32-byte SHA-256
digest. Source/config versions reject the same fixed Unicode White_Space set
at either boundary in Go and PostgreSQL, and matched counts outside the
PostgreSQL `integer` range fail Go validation before SQL. No raw
identity-provider claims are persisted. Generation begins at one for
store-created rows. Database truth requires state changes to use a higher
generation, rejects generation decrease, and requires every evidence write to
advance the authoritative evaluation time. The internal store uses an
expected-generation compare-and-swap for replacement and permits a guarded
unchanged-assignment evidence refresh without advancing generation.

The update trigger is explicitly bound to `public`, has fixed
`search_path=pg_catalog, pg_temp`, uses no `SECURITY DEFINER`, and resolves no
application object through ambient search path. Declarative foreign keys and
checks continuously bind effective normal identities to
`public.normal_organizations`, Default to its distinguished UUID, and each row
to its global User. Trigger rejections use stable SQLSTATE `23514` constraint,
schema, table, and column identities.

No existing User is backfilled, and no User-creation trigger or application
hook creates an assignment. The migration and store do not implement a mapping
resolver, identity-provider integration, login/session/permission/RBAC behavior,
transfer execution, operational-resource ownership, GraphQL/API/UI surfaces,
Engine work, Gateway integration, or production readiness.

The highest valid capability claim is:
**UserOrganizationAssignment additive persistence foundation exists for
explicitly persisted rows.**

## Canonical position 278: Human security generation persistence foundation

Bundle `ms-oncall-human-security-generation-persistence-foundation-v1`
appends one MS OnCall migration at canonical position 278:
`20260903184951-ms-oncall-human-security-generation-persistence.sql`, exact
SHA-256
`442b919a8b001b9cf6ea1a118b0a5ebe7d6b674483ca867e1c264efb7e854d16`.
It binds to Core base commit
`bbdaebfe27a74643e8cdd03d27845ff76e69771b`, base tree
`364ad3fa042b186c3e32b3ee3e4bc25f529c925e`, and Project authorization
commit `3a7bd58b9d1a3c5e866b402f6600e9e416ae2705`, authorization tree
`588b843dd81fb81cdd2ce2aa3e30464bfdb05e10`.

The bundle depends exactly on accepted bundle
`ms-oncall-user-organization-assignment-persistence-foundation-v1`, migration
`20260901220323-ms-oncall-user-organization-assignment-persistence.sql`,
checksum
`b9bbade729665431c23c74c689aa90f1c0ba484678026b6a6398b649f0e21b8e`.
Its dependency evidence records that it appends only after the accepted
UserOrganizationAssignment persistence foundation. Positions 1 through 277
remain unchanged, and the permanent provenance-Foundation boundary remains
position 275.

The migration adds at most one explicitly persisted human security generation
row per global User. Generation begins at one. There is no migration backfill,
User-creation trigger, login hook, or missing-state fallback. The database
rejects non-one inserts, User identity mutation, unchanged or decreasing
generation, skipped generation, and advancement past the PostgreSQL `bigint`
maximum. The only accepted update advances generation by exactly one. Deleting
the global User cascades its sidecar row.

The invariant trigger is explicitly bound to `public`, has fixed
`search_path=pg_catalog, pg_temp`, uses no `SECURITY DEFINER`, and resolves no
application object through ambient search path. Trigger rejections use stable
SQLSTATE `23514` constraint, schema, table, and column identities.

The additive internal User Store seam supports only explicit create, read, and
expected-generation guarded advance. Loaded zero, negative, or nil-identity
state fails closed. A missing row remains NotFound, a stale guarded write is
not retried, and `math.MaxInt64` is rejected before increment SQL is issued.
Existing `users.role` writes neither create nor advance this sidecar state.

This position adds no session persistence, issuance, revocation, authentication
or OIDC wiring, runtime consumer, ExecutionContext construction, role or
privilege coupling, PlatformAdmin grant or assumption semantics, authorization
effect, API, GraphQL, UI, Engine behavior, or Gateway behavior.

The highest valid capability claim is: **Human security generation additive
persistence foundation exists for explicitly persisted rows.**

## Canonical position 279: Session generation binding and human security generation retirement cleanup

Bundle
`ms-oncall-session-generation-binding-human-security-generation-retirement-cleanup-v1`
appends one MS OnCall migration at canonical position 279:
`20260905230921-ms-oncall-session-generation-binding-human-security-generation-retirement-cleanup-v1.sql`,
exact SHA-256
`14b6dc8797bf8a55ccc0d35737dbdafe698c9da601693ac2d651057a7c7aaf5f`.
It binds to Core base commit
`56e688226e2dda22376e331a16961216fc0d5501`, base tree
`d15f45322f722598a483d2c3d87077cbfb848f0f`, and merged Project
authorization commit `120852c2dc74ff474d985cde9c28282a26fbbfb9`, authorization
tree `985695a0cc16e787eeee2eb1d51a853a2d0d1ad2`.

The bundle depends exactly on immutable accepted bundle
`ms-oncall-human-security-generation-persistence-foundation-v1`, migration
`20260903184951-ms-oncall-human-security-generation-persistence.sql`, checksum
`442b919a8b001b9cf6ea1a118b0a5ebe7d6b674483ca867e1c264efb7e854d16`.
Positions 1 through 278 and their provenance remain unchanged; position 278
continues to record truthfully that it introduced the HumanSecurityGeneration
persistence capability.

The position-279 Up migration removes only the
`user_human_security_generations_enforce_invariants` trigger,
`public.ms_oncall_enforce_user_human_security_generation_invariants()`
function, and `public.user_human_security_generations` table. Removing the
table also removes its owned columns, defaults, primary-key constraint/index,
User foreign key, non-nil User constraint, and positive-generation constraint.

The archived Down text reproduces the position-278 Up definition, including the same table, columns, default, primary key, User foreign key with
`ON UPDATE RESTRICT` and `ON DELETE CASCADE`, checks, hardened trigger function,
and trigger. The position-278 definition permits only an initial generation
of one and updates that advance by exactly one, while rejecting User identity
changes and advancement past PostgreSQL `bigint` maximum.

The final position-279 schema retains Organization,
UserOrganizationAssignment, positive AssignmentGeneration and its guarded CAS,
deterministic OrganizationAssignmentResolver, typed ExecutionContext assignment
evidence, Policy Scope Eligibility, Default restrictions, Organization roles,
and PlatformAdmin separation. It contains no active HumanSecurityGeneration
table/model/API and no SessionGenerationBinding API. This retirement implements
no replacement Current Authority or Complete Operation Guard runtime behavior.

The highest valid capability claim is: **The superseded session-generation
binding contract and generic human-security-generation source/current-schema
capability are retired forward.**

## Canonical position 280: Active identity and Organization foundation reconciliation

Bundle `ms-oncall-active-foundation-reconciliation-v1` appends one MS OnCall
migration at canonical position 280:
`20260907222039-ms-oncall-active-foundation-reconciliation-v1.sql`, exact
SHA-256
`9acaa8fa63a136834e13617ff555cb339cee50e65e0607febf3168db1dea9083`.
It binds to Core base commit
`ce8c6049bdedb9f99337ef5b8f90428bee0e68ba`, base tree
`e640f5ce5a448955f76399bc6826f3621f10bba2`, and merged Project
authorization commit `5779724705c3bf0df89896157155eeea404a5273`,
authorization tree `1072b9876f0bbf0401d749fdb0852a32255cc0cd`.

The bundle depends exactly on immutable accepted bundle
`ms-oncall-session-generation-binding-human-security-generation-retirement-cleanup-v1`,
migration
`20260905230921-ms-oncall-session-generation-binding-human-security-generation-retirement-cleanup-v1.sql`,
checksum
`14b6dc8797bf8a55ccc0d35737dbdafe698c9da601693ac2d651057a7c7aaf5f`.
Positions 1 through 279 and their provenance remain unchanged.

The position-280 Up migration removes Organization lifecycle state and the
assignment transfer-state, generation/CAS, evidence-digest, and pending-transfer
columns and enum types. It recreates only the base Organization identity/audit
trigger and UserOrganizationAssignment User-identity trigger. Existing
Organization, NormalOrganization, Default, assignment target, role, exact
ZERO/EXACTLY_ONE/MULTIPLE truth, evaluated-at, source-version, matched-count,
foreign-key, and check-constraint data remain in place.

The archived Down text assumed an empty assignment table and only the
canonical Default Organization. Lower Up targets are rejected for every
state, including that historical bootstrap.

The final position-280 schema has no active Organization lifecycle,
assignment `TRANSITIONING` state, assignment generation/CAS field,
evidence-digest gate, or pending-transfer field. Mapping evaluation timestamp,
source version, and matched count remain bounded audit/source facts, not an
authorization proof.

The highest valid capability claim is: **The active persistence foundation
represents stable Organization identity, Normal/Default classification,
one optional effective assignment, exact mapping cardinality, role, and bounded
mapping audit facts without unimplemented lifecycle, transfer, CAS, or evidence
gate machinery.**
