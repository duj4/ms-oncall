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

func TestWebhookContactMethodPrivacyMigration(t *testing.T) {
	admission := pgtest.Require(t)
	ctx := t.Context()
	allocate := func() (migrate.Connector, *pgx.Conn) {
		t.Helper()
		db := admission.NewDatabase(t, "webhook_privacy_")
		conn, err := db.Connect(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })
		return migrate.Connector(db.Connect), conn
	}

	const baseline = "cross-organization-oncall-directory"
	const migration317 = "webhook-contact-method-private"
	migrations, conn := allocate()
	count, err := migrations.Up(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 316, count)
	baselineCount := count
	tailCount := len(migrate.Names())

	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		require.NoError(t, err)
	}
	check := func(query string, args ...any) {
		t.Helper()
		var ok bool
		require.NoError(t, conn.QueryRow(ctx, query, args...).Scan(&ok))
		require.True(t, ok)
	}

	owner, webhook, other := uuid.New(), uuid.New(), uuid.New()
	exec("INSERT INTO users(id,name,email,role) VALUES($1,'Synthetic owner','','user')", owner)
	exec(`INSERT INTO user_contact_methods(id,user_id,name,type,value) VALUES
		($1,$3,'Existing Webhook','WEBHOOK','https://example.invalid/legacy/fixture'),
		($2,$3,'Existing email','EMAIL','fixture@example.invalid')`, webhook, other, owner)
	exec(`CREATE FUNCTION fixture_reject_backfill() RETURNS trigger LANGUAGE plpgsql AS
		'BEGIN RAISE EXCEPTION ''fixture rejected backfill''; END';
		CREATE TRIGGER fixture_reject_backfill BEFORE UPDATE OF private ON user_contact_methods
		FOR EACH ROW EXECUTE FUNCTION fixture_reject_backfill()`)
	_, err = migrations.Up(ctx, "")
	require.ErrorContains(t, err, "fixture rejected backfill")
	check(`SELECT NOT private AND NOT EXISTS(SELECT FROM pg_constraint
		WHERE conname='contact_method_webhook_private_check') FROM user_contact_methods WHERE id=$1`, webhook)
	exec("DROP TRIGGER fixture_reject_backfill ON user_contact_methods; DROP FUNCTION fixture_reject_backfill()")

	count, err = migrations.Up(ctx, migration317)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	check(`SELECT private AND value='https://example.invalid/legacy/fixture'
		FROM user_contact_methods WHERE id=$1`, webhook)
	check(`SELECT NOT private FROM user_contact_methods WHERE id=$1`, other)

	// Legacy writers continue to work, including an explicit false value.
	exec("UPDATE user_contact_methods SET private=false WHERE id=$1", webhook)
	check(`SELECT private FROM user_contact_methods WHERE id=$1`, webhook)
	legacy := uuid.New()
	exec(`INSERT INTO user_contact_methods(id,user_id,name,type,value,private)
		VALUES($1,$2,'Legacy writer','WEBHOOK','https://example.invalid/new/fixture',false)`, legacy, owner)
	check(`SELECT private FROM user_contact_methods WHERE id=$1`, legacy)

	count, err = migrations.Down(ctx, baseline)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	check(`SELECT private FROM user_contact_methods WHERE id=$1`, webhook)
	count, err = migrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, tailCount-baselineCount, count)
	check(`SELECT private FROM user_contact_methods WHERE id=$1`, webhook)
	canonical := canonicalSchemaThrough(t, conn, "")

	fresh, freshConn := allocate()
	count, err = fresh.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, tailCount, count)
	require.NoError(t, fresh.VerifyAll(ctx))
	require.Equal(t, canonical, canonicalSchemaThrough(t, freshConn, ""))
	expected, err := os.ReadFile("../../migrate/schema.sql")
	require.NoError(t, err)
	require.True(t, bytes.Equal(expected, canonical), "PostgreSQL-generated canonical schema differs")
}
