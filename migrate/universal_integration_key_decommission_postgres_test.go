package migrate

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	pgdump "github.com/target/goalert/devtools/pgdump-lite"
)

const retiredUIKMigration = "universal-integration-key-decommission"

func TestPostgresUniversalIntegrationKeyDecommission(t *testing.T) {
	ctx, database, db := boundedAuditDB(t, 317)
	migrations := Connector(database.Connect)
	org, policy, service, key, retiredKey, auditID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()

	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO organizations(id,classification,display_name,canonical_name)
		VALUES($1,'NORMAL','UIK migration fixture','uik-migration-fixture')`, org)
	exec(`INSERT INTO normal_organizations(organization_id,organization_classification,corporate_mapping_key,iana_time_zone)
		VALUES($1,'NORMAL','uik-migration:fixture','Etc/UTC')`, org)
	exec(`INSERT INTO escalation_policies(id,organization_id,name) VALUES($1,$2,'Migration policy')`, policy, org)
	exec(`INSERT INTO services(id,organization_id,escalation_policy_id,name) VALUES($1,$2,$3,'Migration service')`, service, org, policy)
	exec(`INSERT INTO integration_keys(id,service_id,name,type,audit_resource_id)
		VALUES($1,$2,'Traditional key','generic',$3)`, key, service, auditID)
	for _, kind := range []string{"grafana", "email", "site24x7", "prometheusAlertmanager"} {
		exec(`INSERT INTO integration_keys(service_id,name,type) VALUES($1,$2,$2::text::enum_integration_keys_type)`, service, kind)
	}
	const alertSummary = "Historical universal alert fixture"
	var alertID int64
	require.NoError(t, db.QueryRowContext(ctx, `INSERT INTO alerts(service_id,summary,source,status)
		VALUES($1,$2,'universal','closed') RETURNING id`, service, alertSummary).Scan(&alertID))
	exec(`INSERT INTO alert_logs(alert_id,event,sub_integration_key_audit_id,message) VALUES($1,'created',$2,'historical fixture')`, alertID, auditID)
	event := uuid.New()
	exec(`INSERT INTO product_audit_events(event_id,request_id,attempt_id,occurred_at,actor_kind,authority_source,
		authority_role,organization_role,operation,outcome,reason_code,target_id,target_organization_id)
		VALUES($1,gen_random_uuid(),gen_random_uuid(),now(),'unknown','unknown','unknown','unknown',
		'integration_key.revoke','validation_failed','invalid_fields',$2,$3)`, event, auditID, org)
	dump := func(query string, args ...any) string {
		t.Helper()
		var value string
		require.NoError(t, db.QueryRowContext(ctx, query, args...).Scan(&value))
		return value
	}
	const snapshot = `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.id) FROM integration_keys k WHERE k.type::text<>'universal' OR k.id=$1),
		(SELECT to_jsonb(a) FROM alerts a WHERE a.id=$2),
		(SELECT jsonb_agg(to_jsonb(l) ORDER BY l.id) FROM alert_logs l WHERE l.alert_id=$2),
		(SELECT to_jsonb(e) FROM product_audit_events e WHERE e.event_id=$3))::text`
	before := dump(snapshot, key, alertID, event)
	// The live catalog keeps this witness independent of prepared plans
	// bound to the pre-migration enum type OID.
	const typeOrderQuery = `SELECT string_agg(e.enumlabel::text, ',' ORDER BY e.enumsortorder)
		FROM pg_enum e JOIN pg_type t ON t.oid=e.enumtypid
		WHERE t.typname='enum_integration_keys_type' AND t.typnamespace='public'::regnamespace`
	oldTypeOrder := dump(typeOrderQuery)
	require.Equal(t, "grafana,generic,email,site24x7,prometheusAlertmanager,universal", oldTypeOrder)

	t.Run("retired_key_without_config", func(t *testing.T) {
		exec(`INSERT INTO integration_keys(id,service_id,name,type) VALUES($1,$2,'Retired key','universal')`, retiredKey, service)
		defer exec(`DELETE FROM integration_keys WHERE id=$1`, retiredKey)
		_, err := migrations.Up(ctx, retiredUIKMigration)
		require.ErrorContains(t, err, "prior disposition")
		require.Equal(t, "universal", dump(`SELECT type::text FROM integration_keys WHERE id=$1`, retiredKey))
		require.Equal(t, before, dump(snapshot, key, alertID, event))
	})

	t.Run("config_on_traditional_key", func(t *testing.T) {
		exec(`INSERT INTO uik_config(id,config,primary_token) VALUES($1,'{"Version":1}',$2)`, key, uuid.New())
		defer exec(`DELETE FROM uik_config WHERE id=$1`, key)
		config := dump(`SELECT to_jsonb(c)::text FROM uik_config c WHERE id=$1`, key)
		_, err := migrations.Up(ctx, retiredUIKMigration)
		require.ErrorContains(t, err, "prior disposition")
		require.Equal(t, config, dump(`SELECT to_jsonb(c)::text FROM uik_config c WHERE id=$1`, key))
		require.Equal(t, before, dump(snapshot, key, alertID, event))
		require.Equal(t, "317", dump(`SELECT count(*)::text FROM gorp_migrations`))
	})

	up := func() {
		t.Helper()
		applied, err := migrations.Up(ctx, retiredUIKMigration)
		require.NoError(t, err)
		require.Equal(t, 1, applied)
		require.Equal(t, "true", dump(`SELECT (to_regclass('uik_config') IS NULL)::text`))
		require.Equal(t, strings.TrimSuffix(oldTypeOrder, ",universal"), dump(typeOrderQuery))
		require.Equal(t, before, dump(snapshot, key, alertID, event))
		_, err = db.ExecContext(ctx, `INSERT INTO integration_keys(service_id,name,type) VALUES($1,'Rejected','universal')`, service)
		require.ErrorContains(t, err, "invalid input value for enum")
		_, err = db.ExecContext(ctx, `INSERT INTO alerts(service_id,summary,source) VALUES($1,'Rejected','universal')`, service)
		require.ErrorContains(t, err, "alert source is retired")
	}
	up()
	rolledBack, err := migrations.Down(ctx, "webhook-contact-method-private")
	require.NoError(t, err)
	require.Equal(t, 1, rolledBack)
	require.Equal(t, "0", dump(`SELECT count(*)::text FROM uik_config`))
	require.Equal(t, oldTypeOrder, dump(typeOrderQuery))
	require.Equal(t, "universal", dump(`SELECT 'universal'::enum_integration_keys_type::text`))
	require.Equal(t, before, dump(snapshot, key, alertID, event))
	up()
	exec(`UPDATE alerts SET summary='Updated historical alert', source=source WHERE id=$1`, alertID)
	require.Equal(t, "universal", dump(`SELECT source::text FROM alerts WHERE id=$1`, alertID))
}

func TestPostgresUniversalIntegrationKeyCanonicalSchema(t *testing.T) {
	ctx, database, _ := boundedAuditDB(t, 318)
	conn, err := database.Connect(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close(ctx)) }()
	migrations, err := migrationFS.ReadDir("migrations")
	require.NoError(t, err)
	var disk, data []string
	for _, migration := range migrations {
		filename := migration.Name()
		raw, err := migrationFS.ReadFile("migrations/" + filename)
		require.NoError(t, err)
		disk = append(disk, filename+"\n")
		data = append(data, fmt.Sprintf("%x  migrate/migrations/%s\n", sha256.Sum256(raw), filename))
	}
	sort.Strings(disk)
	sort.Strings(data)
	rows, err := conn.Query(ctx, `SELECT id FROM gorp_migrations ORDER BY id`)
	require.NoError(t, err)
	var applied []string
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		applied = append(applied, id+"\n")
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.Equal(t, disk, applied)
	schema, err := pgdump.DumpSchema(ctx, conn)
	require.NoError(t, err)
	actual := fmt.Appendf(nil, "-- This file is auto-generated by \"make db-schema\"; DO NOT EDIT\n-- DATA=%x  -\n-- DISK=%x  -\n-- PSQL=%x  -\n--\n-- pgdump-lite database dump\n--\n\n%s",
		sha256.Sum256([]byte(strings.Join(data, ""))), sha256.Sum256([]byte(strings.Join(disk, ""))),
		sha256.Sum256([]byte(strings.Join(applied, ""))), schema.String())
	expected, err := os.ReadFile("schema.sql")
	require.NoError(t, err)
	require.True(t, bytes.Equal(expected, actual), "canonical schema differs from private PostgreSQL generation")
}
