package smoke

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/sqlutil"
)

func TestServiceIntegrationKeyMigration(t *testing.T) {
	if !harness.Isolated() {
		t.Skip("requires the private pgtest runner")
	}
	const migration312 = "service-integration-key-lifecycle"
	const migration312ID = "20261206010542-service-integration-key-lifecycle.sql"
	ctx := t.Context()
	maintenance, err := harness.OpenDB("")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, maintenance.Close()) })

	database := func() (string, *pgx.Conn) {
		name := "key_lifecycle_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		quoted := sqlutil.QuoteID(name)
		_, err := maintenance.ExecContext(ctx, "CREATE DATABASE "+quoted)
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := maintenance.ExecContext(cleanup, "DROP DATABASE "+quoted)
			require.NoError(t, err)
		})
		conn, err := harness.Connect(ctx, name)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })
		return name, conn
	}

	name, conn := database()
	migrations := harness.Migrations(name)
	count, err := migrations.Up(ctx, "human-session-lifecycle")
	require.NoError(t, err)
	require.Equal(t, 311, count)
	org, policyID, serviceID, keyID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		require.NoError(t, err)
	}
	exec("INSERT INTO organizations (id, classification, display_name, canonical_name) VALUES ($1, 'NORMAL', 'Migration test', 'integration-key-migration-test')", org)
	exec("INSERT INTO normal_organizations (organization_id, organization_classification, corporate_mapping_key, iana_time_zone) VALUES ($1, 'NORMAL', 'integration-key-migration-test', 'Etc/UTC')", org)
	exec("INSERT INTO escalation_policies (id, organization_id, name) VALUES ($1, $2, 'Migration policy')", policyID, org)
	exec("INSERT INTO services (id, organization_id, escalation_policy_id, name) VALUES ($1, $2, $3, 'Migration service')", serviceID, org, policyID)
	for _, kind := range []string{"generic", "universal"} {
		exec("INSERT INTO integration_keys (id, service_id, name, type) VALUES ($1, $2, 'Synthetic key', $3)", keyID, serviceID, kind)
		if kind == "universal" {
			exec("INSERT INTO uik_config (id, config, primary_token) VALUES ($1, '{}', $2)", keyID, uuid.New())
		}
		_, err = migrations.Up(ctx, migration312)
		require.ErrorContains(t, err, "existing keys have no trustworthy creation or expiration timestamps")
		var count int
		require.NoError(t, conn.QueryRow(ctx, "SELECT count(*) FROM integration_keys WHERE id=$1 AND type=$2", keyID, kind).Scan(&count))
		require.Equal(t, 1, count)
		require.NoError(t, conn.QueryRow(ctx, "SELECT count(*) FROM information_schema.columns WHERE table_name='integration_keys' AND column_name='expires_at'").Scan(&count))
		require.Zero(t, count)
		exec("DELETE FROM integration_keys WHERE id=$1", keyID)
	}
	count, err = migrations.Up(ctx, migration312)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	var applied int
	require.NoError(t, conn.QueryRow(ctx, "SELECT count(*) FROM gorp_migrations").Scan(&applied))
	require.Equal(t, 312, applied)
	canonical := canonicalSchemaThrough(t, conn, migration312ID)

	exec("INSERT INTO integration_keys (id, service_id, name, type) VALUES ($1, $2, 'Synthetic key', 'generic')", keyID, serviceID)
	var durationSeconds int
	require.NoError(t, conn.QueryRow(ctx, "SELECT extract(epoch FROM expires_at - created_at)::integer FROM integration_keys WHERE id=$1", keyID).Scan(&durationSeconds))
	require.Equal(t, 90*24*60*60, durationSeconds)
	_, err = conn.Exec(ctx, "UPDATE integration_keys SET expires_at = expires_at + interval '1 hour' WHERE id=$1", keyID)
	require.ErrorContains(t, err, "integration key lifetime cannot be changed")
	exec("UPDATE integration_keys SET revoked_at = created_at WHERE id=$1", keyID)
	_, err = conn.Exec(ctx, "UPDATE integration_keys SET revoked_at = NULL WHERE id=$1", keyID)
	require.ErrorContains(t, err, "integration key lifetime cannot be changed")
	_, err = migrations.Down(ctx, "human-session-lifecycle")
	require.ErrorContains(t, err, "prevents schema downgrade while keys still exist")
	require.NoError(t, conn.QueryRow(ctx, "SELECT count(*) FROM gorp_migrations").Scan(&applied))
	require.Equal(t, 312, applied)
	exec("DELETE FROM integration_keys WHERE id=$1", keyID)
	count, err = migrations.Down(ctx, "human-session-lifecycle")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	count, err = migrations.Up(ctx, migration312)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, canonical, canonicalSchemaThrough(t, conn, migration312ID))

	freshName, fresh := database()
	freshMigrations := harness.Migrations(freshName)
	count, err = freshMigrations.Up(ctx, migration312)
	require.NoError(t, err)
	require.Equal(t, 312, count)
	require.Equal(t, canonical, canonicalSchemaThrough(t, fresh, migration312ID))
	// Removing all credentials does not authorize dropping compatibility
	// for committed revocation audit history.
	exec(`INSERT INTO product_audit_events (
		event_id, request_id, attempt_id, operation, actor_kind, authority_source,
		authority_role, organization_role, target_id, outcome, reason_code, occurred_at)
		VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'integration_key.revoke',
			'unknown', 'unknown', 'unknown', 'unknown', gen_random_uuid(), 'committed', 'applied', now())`)
	_, err = migrations.Down(ctx, "human-session-lifecycle")
	require.ErrorContains(t, err, "prevents schema downgrade while revocation audit records exist")
	require.NoError(t, conn.QueryRow(ctx, "SELECT count(*) FROM gorp_migrations").Scan(&applied))
	require.Equal(t, 312, applied)

	if output := os.Getenv("INTEGRATION_KEY_SCHEMA_OUT"); output != "" {
		require.True(t, filepath.IsAbs(output))
		f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		require.NoError(t, err)
		_, writeErr := f.Write(canonical)
		require.NoError(t, f.Close())
		require.NoError(t, writeErr)
	}
}
