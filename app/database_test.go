package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/test/smoke/migratetest"
)

func TestDatabaseAdmission(t *testing.T) {
	admission := pgtest.Require(t)
	ctx := t.Context()
	db := admission.NewDatabase(t, "admission_")
	m := migrate.Connector(db.Connect)
	observer, err := db.Connect(ctx)
	require.NoError(t, err)
	defer observer.Close(ctx)
	exec := func(sql string) {
		t.Helper()
		_, err := observer.Exec(ctx, sql)
		require.NoError(t, err)
	}
	rejected := func() {
		t.Helper()
		observer, err := db.Connect(ctx)
		require.NoError(t, err)
		defer observer.Close(ctx)
		before := migratetest.Capture(t, ctx, observer)
		for _, only := range []bool{false, true} {
			require.ErrorIs(t, migrateStartup(ctx, only, m), migrate.ErrSchemaMismatch)
		}
		n, err := m.Up(ctx, "")
		require.ErrorIs(t, err, migrate.ErrSchemaMismatch)
		require.Zero(t, n)
		require.ErrorIs(t, m.VerifyIsLatest(ctx), migrate.ErrSchemaMismatch)
		cfg, err := db.ConnConfig()
		require.NoError(t, err)
		admin, err := currentSchemaDB(ctx, cfg)
		require.ErrorIs(t, err, migrate.ErrSchemaMismatch)
		require.Nil(t, admin)
		before.RequireEqual(t, migratetest.Capture(t, ctx, observer))
	}
	pos := 0
	advance := func(target int) {
		t.Helper()
		n, err := m.Up(ctx, migrate.Names()[target-1])
		require.NoError(t, err)
		require.Equal(t, target-pos, n)
		pos = target
	}
	advance(149)
	exec("CREATE TABLE switchover_state (ok boolean)")
	rejected()
	exec("DROP TABLE switchover_state")
	advance(150)
	exec("UPDATE switchover_state SET current_state='use_next_db'")
	rejected()
	exec("UPDATE switchover_state SET current_state='idle'")
	advance(152)
	exec("INSERT INTO change_log(op,table_name,row_id) VALUES ('UPDATE','users','witness')")
	rejected()
	exec("DELETE FROM change_log WHERE row_id='witness'")
	advance(180)
	advance(181)
	advance(226)
	exec("UPDATE switchover_state SET current_state='in_progress'")
	rejected()
	exec("UPDATE switchover_state SET current_state='idle'")
	advance(227)
	advance(321)
	exec(`INSERT INTO users(id,name,role) VALUES(gen_random_uuid(),'Synthetic','user')`)
	// All nonempty histories are preserved, including the previously accepted
	// reset and greeting examples. No production code interprets these messages.
	var oldID uuid.UUID
	require.NoError(t, observer.QueryRow(ctx, "SELECT db_id FROM switchover_state").Scan(&oldID))
	type node struct {
		ID           uuid.UUID
		CanExec      bool
		OldID, NewID uuid.UUID
		StartedAt    time.Time
	}
	type message struct {
		ID, Node uuid.UUID
		Type     string
		AckID    uuid.UUID
		Data     any
	}
	a := node{uuid.New(), true, oldID, uuid.New(), time.Now()}
	b := a
	b.ID = uuid.New()
	reset := uuid.New()
	seq := []message{
		{uuid.New(), a.ID, "hello", uuid.Nil, a}, {uuid.New(), b.ID, "hello", uuid.Nil, b},
		{uuid.New(), a.ID, "cancel", uuid.Nil, nil}, {reset, a.ID, "reset", uuid.Nil, nil},
		{uuid.New(), a.ID, "hello", reset, a}, {uuid.New(), b.ID, "hello", reset, b},
		{uuid.New(), a.ID, "reset-end", reset, nil},
	}
	for _, tc := range []struct{ name, edit string }{
		{"complete-reset", ""},
		{"runner-up", `UPDATE switchover_log SET data=jsonb_set(data,'{Node}',(SELECT data->'Node' FROM switchover_log WHERE id=6)) WHERE id=7`},
		{"inconsistent-eligibility", `UPDATE switchover_log SET data=jsonb_set(data,'{Data,CanExec}','false') WHERE id=1`},
		{"wrong-ack", `UPDATE switchover_log SET data=jsonb_set(data,'{AckID}',(SELECT data->'ID' FROM switchover_log WHERE id=3)) WHERE id=7`},
		{"gap", "DELETE FROM switchover_log WHERE id=2"},
		{"orphan", "DELETE FROM switchover_log WHERE id<>7; UPDATE switchover_log SET id=1"},
		{"idle-done", `DELETE FROM switchover_log WHERE id<>7; UPDATE switchover_log SET id=1,data=jsonb_set(data,'{Type}','"done"')`},
		{"hello", "DELETE FROM switchover_log WHERE id>1"},
	} {
		for i, msg := range seq {
			data, err := json.Marshal(msg)
			require.NoError(t, err)
			_, err = observer.Exec(ctx, "INSERT INTO switchover_log(id,data) VALUES($1,$2)", i+1, data)
			require.NoError(t, err)
		}
		if tc.edit != "" {
			tag, err := observer.Exec(ctx, tc.edit)
			require.NoError(t, err)
			require.Positive(t, tag.RowsAffected())
		}
		rejected()
		t.Logf("%s preserved at 321, startup and management denied", tc.name)
		exec("DELETE FROM switchover_log")
	}
	for _, pair := range [][2]string{
		{"CREATE TABLE change_log (id bigint)", "DROP TABLE change_log"},
		{"CREATE FUNCTION fn_process_change_log() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'", "DROP FUNCTION fn_process_change_log()"},
		{"ALTER TABLE users DISABLE TRIGGER USER", "ALTER TABLE users ENABLE TRIGGER USER"},
		{"ALTER TABLE switchover_state ENABLE ROW LEVEL SECURITY", "ALTER TABLE switchover_state DISABLE ROW LEVEL SECURITY"},
		{"ALTER TABLE switchover_log ENABLE ROW LEVEL SECURITY", "ALTER TABLE switchover_log DISABLE ROW LEVEL SECURITY"},
		{"ALTER TABLE switchover_log ALTER COLUMN timestamp DROP DEFAULT", "ALTER TABLE switchover_log ALTER COLUMN timestamp SET DEFAULT now()"},
		{"CREATE VIEW retained AS SELECT * FROM switchover_log", "DROP VIEW retained"},
		{"CREATE VIEW retained AS SELECT 'public.switchover_log_pkey'::regclass AS obj", "DROP VIEW retained"},
		{"CREATE VIEW retained AS SELECT 'public.switchover_state_pkey'::regclass AS obj", "DROP VIEW retained"},
		{`DO $$ BEGIN EXECUTE format('CREATE VIEW retained AS SELECT %L::regclass AS obj',
			(SELECT reltoastrelid::regclass FROM pg_class WHERE oid='switchover_log'::regclass)); END $$`, "DROP VIEW retained"},
		{`DO $$ BEGIN EXECUTE format('CREATE VIEW retained AS SELECT %L::regclass AS obj',
			(SELECT indexrelid::regclass FROM pg_index JOIN pg_class ON indrelid=reltoastrelid
			 WHERE pg_class.oid='switchover_log'::regclass)); END $$`, "DROP VIEW retained"},
		{`CREATE FUNCTION retained() RETURNS bigint LANGUAGE sql AS $$ SELECT pg_relation_size('public.switchover_log_pkey') $$`, "DROP FUNCTION retained()"},
		{`CREATE FUNCTION retained() RETURNS regtype LANGUAGE sql AS $$ SELECT 'public._enum_switchover_state'::regtype $$`, "DROP FUNCTION retained()"},
		{"CREATE TABLE retained (state enum_switchover_state[])", "DROP TABLE retained"},
		{"CREATE FUNCTION retained() RETURNS bigint LANGUAGE sql AS 'SELECT count(*) FROM switchover_log'", "DROP FUNCTION retained()"},
		{"CREATE SEQUENCE retained OWNED BY switchover_log.id", "DROP SEQUENCE retained"},
		{"CREATE INDEX retained ON switchover_state(db_id)", "DROP INDEX retained"},
		{"UPDATE switchover_state SET db_id='00000000-0000-0000-0000-000000000000'", "UPDATE switchover_state SET db_id=gen_random_uuid()"},
		{"DELETE FROM switchover_state", "INSERT INTO switchover_state(ok,current_state) VALUES(true,'idle')"},
		{"ALTER TABLE switchover_state DROP CONSTRAINT switchover_state_ok_check", "ALTER TABLE switchover_state ADD CONSTRAINT switchover_state_ok_check CHECK(ok)"},
		{"ALTER TABLE switchover_log RENAME TO retained", "ALTER TABLE retained RENAME TO switchover_log"},
		{"ALTER TABLE switchover_state RENAME TO retained", "ALTER TABLE retained RENAME TO switchover_state"},
	} {
		exec(pair[0])
		rejected()
		t.Log("blocked before 322:", pair[0])
		exec(pair[1])
	}
	limited := migrate.Connector(func(ctx context.Context) (*pgx.Conn, error) {
		c, err := db.Connect(ctx)
		if err != nil {
			return nil, err
		}
		_, err = c.Exec(ctx, "SET ROLE pg_read_all_stats")
		if err != nil {
			_ = c.Close(ctx)
			return nil, err
		}
		return c, nil
	})
	n, err := limited.ApplyAll(ctx)
	var denied *pgconn.PgError
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code)
	require.Zero(t, n)
	broken := migrate.Connector(func(ctx context.Context) (*pgx.Conn, error) {
		c, err := db.Connect(ctx)
		if err == nil {
			_ = c.Close(ctx)
		}
		return c, err
	})
	n, err = broken.ApplyAll(ctx)
	require.Error(t, err)
	require.Zero(t, n)
	advance(322)
	for _, size := range []int{12, 128, 512} {
		_, err = observer.Exec(ctx, `INSERT INTO switchover_log(id,data) SELECT i,$1::jsonb||jsonb_build_object('ID',gen_random_uuid()) FROM generate_series(1,$2::int)i`, mustMessage(t, seq[0]), size)
		require.NoError(t, err)
		rejected()
		t.Logf("%d greetings preserved at 322", size)
		exec("DELETE FROM switchover_log")
	}
	before := migratetest.Capture(t, ctx, observer)
	require.ErrorContains(t, migrateStartup(ctx, true, m), "has not been applied")
	before.RequireEqual(t, migratetest.Capture(t, ctx, observer))
	require.NoError(t, migrateStartup(ctx, false, m))
	require.NoError(t, migrateStartup(ctx, true, m))
	require.NoError(t, m.VerifyIsLatest(ctx))
	after := migratetest.Capture(t, ctx, observer)
	require.Len(t, after["public.gorp_migrations"], 323)
	require.Len(t, after["public.ms_oncall_migration_provenance"], 323)
	require.NotContains(t, after, "public.switchover_state")
	require.NotContains(t, after, "public.switchover_log")
	for name, rows := range before {
		if strings.HasPrefix(name, "public.") && name != "public.gorp_migrations" && name != "public.ms_oncall_migration_provenance" && !strings.HasPrefix(name, "public.switchover_") {
			require.Contains(t, after, name)
			require.Equal(t, rows, after[name], name)
		}
	}
	cfg, err := db.ConnConfig()
	require.NoError(t, err)
	admin, err := currentSchemaDB(ctx, cfg)
	require.NoError(t, err)
	defer admin.Close()
	admin.SetMaxOpenConns(1)
	var pid, next int
	require.NoError(t, admin.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid))
	require.NoError(t, admin.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&next))
	require.Equal(t, pid, next)
	pool, err := db.OpenPool(ctx)
	require.NoError(t, err)
	defer pool.Close()
	require.NoError(t, pool.Ping(ctx))
	pool.Reset()
	require.NoError(t, pool.Ping(ctx))
	listener, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig)
	require.NoError(t, err)
	defer listener.Close(ctx)
	_, err = listener.Exec(ctx, "LISTEN synthetic")
	require.NoError(t, err)
}

func mustMessage(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return data
}
