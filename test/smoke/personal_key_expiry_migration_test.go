package smoke

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
)

func TestPersonalKeyExpiryMigration(t *testing.T) {
	checkPersonalKeyExpiryMigration(t, "")
}

// Exercise the same data checks at the feature boundary and at the tail.
func TestForwardPersonalKeyExpiryMigration(t *testing.T) {
	checkPersonalKeyExpiryMigration(t, migrate.Names()[314])
}

func checkPersonalKeyExpiryMigration(t *testing.T, target string) {
	admission := pgtest.Require(t)
	ctx := t.Context()
	allocate := func() (migrate.Connector, *pgx.Conn) {
		t.Helper()
		database := admission.NewDatabase(t, "personal_expiry_")
		conn, err := database.Connect(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })
		return migrate.Connector(database.Connect), conn
	}
	const baseline = "personal-graphql-api-key"
	migrations, conn := allocate()
	count, err := migrations.Up(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 314, count)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		require.NoError(t, err)
	}
	check := func(query string, args ...any) {
		t.Helper()
		var result bool
		require.NoError(t, conn.QueryRow(ctx, query, args...).Scan(&result))
		require.True(t, result)
	}
	userID, keyID, eventID := uuid.New(), uuid.New(), uuid.New()
	exec("INSERT INTO users(id,name,email,role) VALUES($1,'Synthetic Owner','','user')", userID)
	exec(`INSERT INTO personal_graphql_api_keys (id,user_id,token_digest,home_organization_id,organization_role,
		platform_admin,authority_version,name,created_at,expires_at)
		VALUES ($1,$2,decode(repeat('ab',32),'hex'),gen_random_uuid(),'ORG_MEMBER',false,1,'Synthetic key',now(),now()+interval '24 hours')`, keyID, userID)
	exec(`INSERT INTO product_audit_events (event_id,request_id,attempt_id,operation,actor_kind,actor_id,
		authority_source,authority_role,organization_role,actor_home_organization_id,target_id,
		outcome,reason_code,occurred_at)
		VALUES ($1,gen_random_uuid(),gen_random_uuid(),'personal_key.create','human',$2,
			'current_local_user_organization_at_admission','org_member','ORG_MEMBER',gen_random_uuid(),
			$3,'committed','applied',now())`, eventID, userID, keyID)

	// Force a late DDL failure and verify all preceding statements rolled back.
	exec("CREATE TABLE personal_key_expiry_reminders (sentinel integer)")
	_, err = migrations.Up(ctx, target)
	require.Error(t, err)
	check(`SELECT to_regclass('personal_key_expiry_scan') IS NULL
		AND to_regclass('personal_graphql_api_keys_expiry_idx') IS NULL`)
	exec("DROP TABLE personal_key_expiry_reminders")
	position := 315
	if target == "" {
		position = len(migrate.Names())
	}
	count, err = migrations.Up(ctx, target)
	require.NoError(t, err)
	require.Equal(t, position-314, count)
	verifyMigrationPosition(t, migrations, position)

	exec(`INSERT INTO personal_key_expiry_reminders (key_id,stage,destination_digest,stage_end,retain_until,state)
		VALUES ($1,1,decode(repeat('00',32),'hex'),now(),now()+interval '1 day','sent')`, keyID)
	requireMigrationRefusal(t, migrations, baseline)
	verifyMigrationPosition(t, migrations, position)
	exec("DELETE FROM personal_key_expiry_reminders")
	exec("INSERT INTO river_job (kind,queue,args,max_attempts) VALUES ('personal_key_expiry_scan','personal-key-expiry','{}',1)")
	requireMigrationRefusal(t, migrations, baseline)
	verifyMigrationPosition(t, migrations, position)
	exec("DELETE FROM river_job WHERE queue='personal-key-expiry'")

	requireMigrationRefusal(t, migrations, baseline)
	check(`SELECT to_regclass('personal_key_expiry_reminders') IS NOT NULL
		AND EXISTS (SELECT FROM personal_graphql_api_keys WHERE id=$1)
		AND EXISTS (SELECT FROM product_audit_events WHERE event_id=$2)`, keyID, eventID)
	verifyMigrationPosition(t, migrations, position)
	count, err = migrations.ApplyAll(ctx)
	require.NoError(t, err)
	require.Equal(t, len(migrate.Names())-position, count)
	require.NoError(t, migrations.VerifyAll(ctx))
	t.Logf("verified position=%d before and after lower refusal, applied remaining=%d", position, count)
	canonical := canonicalSchemaThrough(t, conn, "")

	freshMigrations, fresh := allocate()
	count, err = freshMigrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, len(migrate.Names()), count)
	require.NoError(t, freshMigrations.VerifyAll(ctx))
	require.Equal(t, canonical, canonicalSchemaThrough(t, fresh, ""))
	expected, err := os.ReadFile("../../migrate/schema.sql")
	require.NoError(t, err)
	require.True(t, bytes.Equal(expected, canonical), "PostgreSQL-generated canonical schema differs")
}
