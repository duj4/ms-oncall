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

func TestServiceIntegrationKeyExpiryMigration(t *testing.T) {
	if !harness.Isolated() {
		t.Skip("requires the private pgtest runner")
	}
	ctx := t.Context()
	maintenance, err := harness.OpenDB("")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, maintenance.Close()) })
	database := func() (string, *pgx.Conn) {
		name := "key_expiry_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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

	const baseline = "service-integration-key-lifecycle"
	name, conn := database()
	migrations := harness.Migrations(name)
	count, err := migrations.Up(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 312, count)
	org, policyID, serviceID, keyID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		require.NoError(t, err)
	}
	exec("INSERT INTO organizations (id, classification, display_name, canonical_name) VALUES ($1, 'NORMAL', 'Expiry migration test', 'key-expiry-migration-test')", org)
	exec("INSERT INTO normal_organizations (organization_id, organization_classification, corporate_mapping_key, iana_time_zone) VALUES ($1, 'NORMAL', 'key-expiry-migration-test', 'Etc/UTC')", org)
	exec("INSERT INTO escalation_policies (id, organization_id, name) VALUES ($1, $2, 'Expiry migration policy')", policyID, org)
	exec("INSERT INTO services (id, organization_id, escalation_policy_id, name) VALUES ($1, $2, $3, 'Expiry migration service')", serviceID, org, policyID)
	exec("INSERT INTO integration_keys (id, service_id, name, type) VALUES ($1, $2, 'Synthetic key', 'generic')", keyID, serviceID)

	// Force a late failure inside Migration 313 and prove preceding DDL rolls back.
	exec("CREATE TABLE integration_key_expiry_reminders (sentinel integer)")
	_, err = migrations.Up(ctx, "")
	require.Error(t, err)
	var absent bool
	require.NoError(t, conn.QueryRow(ctx, "SELECT to_regclass('organization_expiry_recipients') IS NULL").Scan(&absent))
	require.True(t, absent)
	exec("DROP TABLE integration_key_expiry_reminders")

	count, err = migrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.NoError(t, migrations.VerifyAll(ctx))
	canonical := humanSessionCanonicalSchema(t, conn)

	exec("INSERT INTO organization_expiry_recipients VALUES ($1, ARRAY['team@example.test'], ARRAY['team@example.test'], 1)", org)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	require.NoError(t, migrations.VerifyAll(ctx))
	exec("DELETE FROM organization_expiry_recipients WHERE organization_id=$1", org)

	exec(`INSERT INTO integration_key_expiry_reminders (key_audit_id, stage, destination_digest, stage_end)
		SELECT audit_resource_id, 14, decode(repeat('ab',32),'hex'), expires_at
		FROM integration_keys WHERE id=$1`, keyID)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	require.NoError(t, migrations.VerifyAll(ctx))
	exec("DELETE FROM integration_key_expiry_reminders")
	exec("INSERT INTO river_job (kind, queue, args, max_attempts) VALUES ('integration_key_expiry_scan','integration-key-expiry','{}',1)")
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	require.NoError(t, migrations.VerifyAll(ctx))
	exec("DELETE FROM river_job WHERE queue='integration-key-expiry'")

	count, err = migrations.Down(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	count, err = migrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, canonical, humanSessionCanonicalSchema(t, conn))

	exec(`INSERT INTO product_audit_events (event_id, request_id, attempt_id, operation,
		actor_kind, authority_source, authority_role, organization_role, target_id, target_organization_id,
		outcome, reason_code, occurred_at)
		VALUES (gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'service.expiry_recipients.update',
			'unknown','unknown','unknown','unknown',$1,$2,'committed','applied',now())`, serviceID, org)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	require.NoError(t, migrations.VerifyAll(ctx))

	freshName, fresh := database()
	count, err = harness.Migrations(freshName).Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, 313, count)
	require.NoError(t, harness.Migrations(freshName).VerifyAll(ctx))
	require.Equal(t, canonical, humanSessionCanonicalSchema(t, fresh))

	if output := os.Getenv("INTEGRATION_KEY_EXPIRY_SCHEMA_OUT"); output != "" {
		require.True(t, filepath.IsAbs(output))
		f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		require.NoError(t, err)
		_, writeErr := f.Write(canonical)
		require.NoError(t, f.Close())
		require.NoError(t, writeErr)
	} else {
		expected, err := os.ReadFile("../../migrate/schema.sql")
		require.NoError(t, err)
		require.Equal(t, expected, canonical)
	}
}
