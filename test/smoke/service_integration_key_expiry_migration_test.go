package smoke

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
)

func TestServiceIntegrationKeyExpiryMigration(t *testing.T) {
	admission := pgtest.Require(t)
	ctx := t.Context()
	allocate := func() (migrate.Connector, *pgx.Conn) {
		t.Helper()
		database := admission.NewDatabase(t, "key_expiry_")
		conn, err := database.Connect(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })
		return migrate.Connector(database.Connect), conn
	}

	const baseline = "service-integration-key-lifecycle"
	const migration313 = "service-integration-key-expiry-notification"
	const migration313ID = "20261206115044-service-integration-key-expiry-notification.sql"
	verify313 := func(migrations migrate.Connector) {
		t.Helper()
		require.ErrorContains(t, migrations.VerifyIsLatest(ctx), "latest migration in DB is '"+migration313ID+"' but expected")
	}
	migrations, conn := allocate()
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
	_, err = migrations.Up(ctx, migration313)
	require.Error(t, err)
	var absent bool
	require.NoError(t, conn.QueryRow(ctx, "SELECT to_regclass('organization_expiry_recipients') IS NULL").Scan(&absent))
	require.True(t, absent)
	exec("DROP TABLE integration_key_expiry_reminders")

	count, err = migrations.Up(ctx, migration313)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	verify313(migrations)
	canonical := canonicalSchemaThrough(t, conn, migration313ID)

	exec("INSERT INTO organization_expiry_recipients VALUES ($1, ARRAY['team@example.test'], ARRAY['team@example.test'], 1)", org)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	verify313(migrations)
	exec("DELETE FROM organization_expiry_recipients WHERE organization_id=$1", org)

	exec(`INSERT INTO integration_key_expiry_reminders (key_audit_id, stage, destination_digest, stage_end)
		SELECT audit_resource_id, 14, decode(repeat('ab',32),'hex'), expires_at
		FROM integration_keys WHERE id=$1`, keyID)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	verify313(migrations)
	exec("DELETE FROM integration_key_expiry_reminders")
	exec("INSERT INTO river_job (kind, queue, args, max_attempts) VALUES ('integration_key_expiry_scan','integration-key-expiry','{}',1)")
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	verify313(migrations)
	exec("DELETE FROM river_job WHERE queue='integration-key-expiry'")

	count, err = migrations.Down(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	count, err = migrations.Up(ctx, migration313)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, canonical, canonicalSchemaThrough(t, conn, migration313ID))

	exec(`INSERT INTO product_audit_events (event_id, request_id, attempt_id, operation,
		actor_kind, authority_source, authority_role, organization_role, target_id, target_organization_id,
		outcome, reason_code, occurred_at)
		VALUES (gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'service.expiry_recipients.update',
			'unknown','unknown','unknown','unknown',$1,$2,'committed','applied',now())`, serviceID, org)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	verify313(migrations)

	freshMigrations, fresh := allocate()
	count, err = freshMigrations.Up(ctx, migration313)
	require.NoError(t, err)
	require.Equal(t, 313, count)
	verify313(freshMigrations)
	require.Equal(t, canonical, canonicalSchemaThrough(t, fresh, migration313ID))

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
		count, err = freshMigrations.Up(ctx, "")
		require.NoError(t, err)
		require.Equal(t, len(migrate.Names())-313, count)
		require.NoError(t, freshMigrations.VerifyAll(ctx))
		require.Equal(t, expected, canonicalSchemaThrough(t, fresh, ""))
	}
}
