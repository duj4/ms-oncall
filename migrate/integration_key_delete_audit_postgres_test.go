package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	keyaudit "github.com/target/goalert/integrationkey/deleteaudit"
	"github.com/target/goalert/test/smoke/migratetest"
)

func TestIntegrationKeyDeleteAudit298CanonicalHistory(t *testing.T) {
	h, err := loadEmbeddedHistory()
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(h.entries), 304)
	e := h.entries[297]
	require.Equal(t, "20261111004634-integration-key-delete-audit.sql", e.ID)
	require.Equal(t, h.entries[296].ID, e.PredecessorID)
	marker := []byte(",\n    {\n      \"id\": \"ms-oncall-integration-key-delete-audit-d09-sd4\",")
	i := bytes.Index(h.manifest, marker)
	require.Positive(t, i)
	prefix := append(append([]byte{}, h.manifest[:i]...), []byte("\n  ]\n}\n")...)
	require.Equal(t, "25128ab8440376947a0162aa3f81926e6d6fa77b7d9b7adfc9d644127952feeb", fmt.Sprintf("%x", sha256.Sum256(prefix)))
}

func TestPostgresIntegrationKeyDeleteAuditSchemaAndReplay(t *testing.T) {
	checkKeyHistoryBoundary(t, false)
}

// Exercise the same refusal and data assertions at a compatible prefix,
// independently of the historical tail test and its later prerequisites.
func TestPostgresForwardKeyHistory(t *testing.T) { checkKeyHistoryBoundary(t, true) }

// A nonempty 311 database must stop at 312 without changing data, DDL or either ledger.
func requireLegacyKeyRefusal(t *testing.T, ctx context.Context, m Connector) {
	t.Helper()
	c := forwardObserver(t, m)
	before := migratetest.Capture(t, ctx, c)
	require.Len(t, before["public.gorp_migrations"], 311)
	require.Len(t, before["public.ms_oncall_migration_provenance"], 311)
	require.NotEmpty(t, before["public.integration_keys"])
	n, err := m.Up(ctx, Names()[312-1])
	require.Zero(t, n)
	require.Contains(t, requireSQLState(t, err, "55000").Message, "requires an empty integration_keys")
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
	requireAdvance(t, ctx, m, Names()[311-1], 0)
	t.Log("312 refused nonempty keys, unchanged 311 state verified")
}

type keyAuditFixture struct {
	db  *sql.DB
	raw string
}

func checkKeyHistoryBoundary(t *testing.T, boundary bool) {
	stops := []int{298, 311, len(Names())}
	if boundary {
		stops = []int{311}
	}
	for _, start := range []int{297, 298} {
		t.Run(fmt.Sprint(start), func(t *testing.T) {
			// Use independent databases. Deleting a key in one test never
			// makes another database eligible for migration 312.
			var fixtures []keyAuditFixture
			for _, stop := range stops {
				fixtures = append(fixtures, integrationKeyDeleteAuditSchemaAndReplay(t, start, stop))
			}
			// Bypass the typed writer: SQL itself rejects invalid/null closed fields.
			for field, value := range map[string]any{
				"root_type": "other", "cause": "SYNTHETIC_SECRET", "schema_version": 2, "operation": "other", "record_kind": "other",
				"root_resource_id": nil, "parent_service_id": nil, "target_organization_id": nil, "target_org_resolution": "unknown",
				"actor_kind": "unknown", "authority_source": "caller", "provenance": "CASCADE", "deletion_mechanism": "fk_cascade",
				"outcome": "tx_failed", "reason_code": "SYNTHETIC_SECRET", "actor_id": uuid.NewString(), "occurred_at": "infinity",
			} {
				t.Run(field, func(t *testing.T) {
					for i, fixture := range fixtures {
						t.Logf("checking %s at %d", field, stops[i])
						var row map[string]any
						require.NoError(t, json.Unmarshal([]byte(fixture.raw), &row))
						row["event_id"], row["attempt_id"] = uuid.NewString(), uuid.NewString()
						row[field] = value
						b, err := json.Marshal(row)
						require.NoError(t, err)
						_, err = fixture.db.ExecContext(t.Context(), `INSERT INTO integration_key_delete_audit_events SELECT (jsonb_populate_record(NULL::integration_key_delete_audit_events,$1::jsonb)).*`, string(b))
						pg := requireSQLState(t, err, "23514")
						require.Equal(t, "integration_key_delete_audit_events", pg.TableName)
					}
				})
			}
			for _, fixture := range fixtures {
				require.Equal(t, 1, enforcementCount(t, t.Context(), fixture.db, "SELECT count(*) FROM integration_key_delete_audit_events"))
			}
		})
	}
}

func integrationKeyDeleteAuditSchemaAndReplay(t *testing.T, start, stop int) keyAuditFixture {
	ctx, uri, db := boundedAuditDB(t, start)
	var version string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT current_setting('server_version')`).Scan(&version))
	t.Log("Actual PostgreSQL version:", version)
	f := newBoundedFixture(t, ctx, db)
	policy, svc, credential := uuid.New(), uuid.New(), uuid.New()
	_, err := db.ExecContext(ctx, `INSERT INTO escalation_policies(id,organization_id,name) VALUES($1,$2,'SD4 synthetic')`, policy, f.org)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO services(id,organization_id,name,escalation_policy_id) VALUES($1,$2,'SD4 synthetic',$3)`, svc, f.org, policy)
	require.NoError(t, err)
	m := Connector(uri.Connect)
	c := forwardObserver(t, m)
	if stop == len(Names()) {
		requireAdvance(t, ctx, m, Names()[312-1], 312-start)
	}
	var safe uuid.UUID
	require.NoError(t, db.QueryRowContext(ctx, `INSERT INTO integration_keys(id,service_id,name,type) VALUES($1,$2,'SYNTHETIC_NAME_SECRET','generic') RETURNING audit_resource_id`, credential, svc).Scan(&safe))
	require.NotEqual(t, uuid.Nil, safe)
	require.NotEqual(t, credential, safe)
	switch stop {
	case 298, 311:
		requireAdvance(t, ctx, m, Names()[298-1], 298-start)
		if stop == 311 {
			requireAdvance(t, ctx, m, Names()[311-1], 311-298)
			requireLegacyKeyRefusal(t, ctx, m)
		}
	default:
		requireAdvance(t, ctx, m, "", len(Names())-312)
		require.NoError(t, m.VerifyAll(ctx))
		require.NoError(t, m.VerifyIsLatest(ctx))
		checkForward(t, c, `SELECT expires_at=created_at+interval '2160 hours' AND revoked_at IS NULL
			FROM integration_keys WHERE id=$1`, credential)
	}
	checkForward(t, c, `SELECT k.audit_resource_id=$2 AND k.service_id=$3 AND s.organization_id=$4 AND k.type='generic'
		FROM integration_keys k JOIN services s ON s.id=k.service_id WHERE k.id=$1`, credential, safe, svc, f.org)
	var owner, insertOK, execOK, publicTable, publicFunction bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT pg_get_userbyid(c.relowner)=current_user,has_table_privilege(current_user,c.oid,'INSERT'),has_function_privilege(current_user,'integration_key_delete_append_only()','EXECUTE'),EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) WHERE grantee=0),EXISTS(SELECT FROM pg_proc p,LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='integration_key_delete_append_only()'::regprocedure AND a.grantee=0) FROM pg_class c WHERE c.oid='integration_key_delete_audit_events'::regclass`).Scan(&owner, &insertOK, &execOK, &publicTable, &publicFunction))
	require.True(t, owner)
	require.True(t, insertOK)
	require.True(t, execOK)
	require.False(t, publicTable)
	require.False(t, publicFunction)
	e := keyaudit.Event{SchemaVersion: 1, EventID: uuid.New(), RequestID: uuid.New(), ExecutionID: uuid.New(), AttemptID: uuid.New(), RecordKind: "success_witness", ResourceID: safe, ParentServiceID: svc, TargetOrganizationID: f.org, TargetOrgResolution: "known_normal", Provenance: "EXPLICIT", DeletionMechanism: "explicit_sql", Cause: "explicit_target", ActorKind: "internal_system", AuthoritySource: "trusted_internal_system", AuthorityRole: "internal_system", OrganizationRole: "unknown", Outcome: "committed", Reason: "deleted", OccurredAt: time.Now()}
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	require.NoError(t, keyaudit.Append(ctx, tx, e))
	require.NoError(t, keyaudit.Append(ctx, tx, e))
	// The same migrated PostgreSQL identity stages audit INSERT and business DELETE.
	var deleted uuid.UUID
	require.NoError(t, tx.QueryRowContext(ctx, `DELETE FROM integration_keys WHERE id=$1 RETURNING audit_resource_id`, credential).Scan(&deleted))
	require.Equal(t, safe, deleted)
	require.NoError(t, tx.Commit())
	checkForward(t, c, `SELECT NOT EXISTS(SELECT FROM integration_keys WHERE id=$1 OR audit_resource_id=$2)
		AND count(*)=1 AND bool_and(event_id=$3 AND root_resource_id=$2 AND parent_service_id=$4
			AND target_organization_id=$5 AND actor_kind='internal_system' AND actor_id IS NULL
			AND record_kind='success_witness' AND outcome='committed')
		FROM integration_key_delete_audit_events`, credential, safe, e.EventID, svc, f.org)
	var raw string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_jsonb(e)::text FROM integration_key_delete_audit_events e WHERE event_id=$1`, e.EventID).Scan(&raw))
	if stop == len(Names()) {
		checkForward(t, c, "SELECT represented_human_id IS NULL FROM integration_key_delete_audit_events WHERE event_id=$1", e.EventID)
	}
	require.NotContains(t, raw, credential.String())
	require.NotContains(t, raw, "SYNTHETIC_")
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	conflict := e
	conflict.ParentServiceID = uuid.New()
	require.ErrorIs(t, keyaudit.Append(ctx, tx, conflict), keyaudit.ErrConflict)
	require.NoError(t, tx.Rollback())
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	duplicate := e
	duplicate.EventID = uuid.New()
	require.ErrorIs(t, keyaudit.Append(ctx, tx, duplicate), keyaudit.ErrUnavailable)
	require.NoError(t, tx.Rollback())
	for _, q := range []string{`UPDATE integration_key_delete_audit_events SET reason_code=reason_code`, `DELETE FROM integration_key_delete_audit_events`, `TRUNCATE integration_key_delete_audit_events`} {
		_, err = db.ExecContext(ctx, q)
		var pg *pgconn.PgError
		require.ErrorAs(t, err, &pg)
		require.Equal(t, "55000", pg.Code)
	}
	var fk int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='integration_key_delete_audit_events'::regclass AND contype='f'`).Scan(&fk))
	require.Zero(t, fk)
	require.NoError(t, db.QueryRowContext(ctx, `DELETE FROM services WHERE id=$1 RETURNING id`, svc).Scan(&deleted))
	require.Equal(t, svc, deleted)
	var after string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_jsonb(e)::text FROM integration_key_delete_audit_events e WHERE event_id=$1`, e.EventID).Scan(&after))
	require.Equal(t, raw, after)
	requireLowerTarget(t, ctx, m, "service-cascade-b2-effects")
	requireAdvance(t, ctx, m, Names()[stop-1], 0)
	t.Logf("%d to %d: key identity, privileges, committed delete, replay conflicts and retained audit verified", start, stop)
	return keyAuditFixture{db: db, raw: raw}
}
