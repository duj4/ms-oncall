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

func TestPersonalGraphQLKeyMigration(t *testing.T) {
	ctx := t.Context()
	admission := pgtest.Require(t)
	database := func() (migrate.Connector, *pgx.Conn) {
		allocation := admission.NewDatabase(t, "personal_key_")
		conn, err := allocation.Connect(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })
		return migrate.Connector(allocation.Connect), conn
	}

	const baseline = "service-integration-key-expiry-notification"
	const migration314 = "personal-graphql-api-key"
	const migration314ID = "20261206154550-personal-graphql-api-key.sql"
	migrations, conn := database()
	n, err := migrations.Up(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 313, n)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		require.NoError(t, err)
	}
	previousID := uuid.New()
	exec(`INSERT INTO users(id,name,email,role) VALUES($1,'Legacy issuer','','user')`, previousID)
	key := uuid.New()
	exec(`INSERT INTO gql_api_keys(id, name, description, expires_at, policy, created_by)
		VALUES ($1,'Legacy GraphQL Key','Synthetic migration history',now()+interval '1 day','{}',$2)`, key, previousID)
	exec(`INSERT INTO gql_api_key_usage (api_key_id, ip_address, user_agent) VALUES ($1,'192.0.2.1','Synthetic')`, key)

	exec(`CREATE TABLE personal_graphql_api_keys (sentinel int)`)
	_, err = migrations.Up(ctx, migration314)
	require.Error(t, err)
	var found bool
	require.NoError(t, conn.QueryRow(ctx, `SELECT EXISTS(SELECT FROM information_schema.columns
		WHERE table_name='users' AND column_name='personal_key_authority_version')`).Scan(&found))
	require.False(t, found)
	exec(`DROP TABLE personal_graphql_api_keys`)

	n, err = migrations.Up(ctx, migration314)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.ErrorContains(t, migrations.VerifyIsLatest(ctx), "latest migration in DB is '"+migration314ID+"' but expected")
	canonical := canonicalSchemaThrough(t, conn, migration314ID)
	require.NoError(t, conn.QueryRow(ctx, `SELECT EXISTS (SELECT FROM gql_api_keys k JOIN gql_api_key_usage u ON u.api_key_id=k.id
		WHERE k.id=$1 AND k.created_by=$2 AND u.ip_address='192.0.2.1' AND u.user_agent='Synthetic')
		AND NOT EXISTS (SELECT FROM personal_graphql_api_keys)`, key, previousID).Scan(&found))
	require.True(t, found)

	exec(`INSERT INTO personal_graphql_api_keys(id,user_id,token_digest,home_organization_id,organization_role,
		platform_admin,authority_version,name,created_at,expires_at)
		VALUES (gen_random_uuid(),$1,decode(repeat('d1',32),'hex'),gen_random_uuid(),'ORG_MEMBER',false,1,
			'Synthetic lifecycle',now(),now()+interval '24 hours')`, previousID)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	require.ErrorContains(t, migrations.VerifyIsLatest(ctx), "latest migration in DB is '"+migration314ID+"' but expected")
	exec("DELETE FROM personal_graphql_api_keys")

	n, err = migrations.Down(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = migrations.Up(ctx, migration314)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, canonical, canonicalSchemaThrough(t, conn, migration314ID))

	exec(`INSERT INTO product_audit_events (event_id,request_id,attempt_id,operation,actor_kind,
		actor_id,authority_source,authority_role,organization_role,actor_home_organization_id,target_id,
		outcome,reason_code,occurred_at)
		VALUES (gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'personal_key.revoke','human',
			$1,'current_local_user_organization_at_admission','org_member','ORG_MEMBER',gen_random_uuid(),
			gen_random_uuid(),'committed','applied',now())`, previousID)
	_, err = migrations.Down(ctx, baseline)
	require.ErrorContains(t, err, "downgrade would lose")
	require.ErrorContains(t, migrations.VerifyIsLatest(ctx), "latest migration in DB is '"+migration314ID+"' but expected")

	freshMigrations, fresh := database()
	n, err = freshMigrations.Up(ctx, migration314)
	require.NoError(t, err)
	require.Equal(t, 314, n)
	require.ErrorContains(t, freshMigrations.VerifyIsLatest(ctx), "latest migration in DB is '"+migration314ID+"' but expected")
	require.Equal(t, canonical, canonicalSchemaThrough(t, fresh, migration314ID))

	expected, err := os.ReadFile("../../migrate/schema.sql")
	require.NoError(t, err)
	n, err = freshMigrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, len(migrate.Names())-314, n)
	require.NoError(t, freshMigrations.VerifyAll(ctx))
	require.True(t, bytes.Equal(expected, canonicalSchemaThrough(t, fresh, "")), "PostgreSQL-generated canonical schema differs")
}
