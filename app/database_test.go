package app

import (
	"context"
	"testing"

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
	// Keep a genuine idle history, including a completed reset. A later
	// reset cannot legitimize a transfer or compensate for missing events.
	exec(`WITH ids AS (
 SELECT gen_random_uuid() AS node, gen_random_uuid() AS target, gen_random_uuid() AS request,
 '00000000-0000-0000-0000-000000000000'::uuid AS none, db_id FROM switchover_state
)
INSERT INTO switchover_log(id,data)
SELECT ord, jsonb_build_object('ID',CASE WHEN ord=3 THEN request ELSE gen_random_uuid() END,
 'Node',node,'Type',kind,'AckID',CASE WHEN ord>=4 THEN request ELSE none END,
 'Data',CASE WHEN kind='hello' THEN jsonb_build_object('ID',node,'CanExec',true,'OldID',db_id,'NewID',target) END)
FROM ids, (VALUES (1,'hello'),(2,'cancel'),(3,'reset'),(4,'hello'),(5,'reset-end')) e(ord,kind)`)
	advance(228)
	for _, damage := range []string{
		`UPDATE switchover_log SET id=6 WHERE id=5`,
		`UPDATE switchover_log SET data=jsonb_set(data,'{Type}','"done"') WHERE id=1`,
		`UPDATE switchover_log SET data=jsonb_set(data,'{Type}','"execute"') WHERE id=1`,
		`UPDATE switchover_log SET data=jsonb_set(data,'{Type}','"hello"') WHERE id=3`,
		`UPDATE switchover_log SET data=jsonb_set(data,'{AckID}',to_jsonb(gen_random_uuid())) WHERE id=5`,
		`UPDATE switchover_log SET data=jsonb_set(data,'{Data,OldID}',to_jsonb(gen_random_uuid())) WHERE id=1`,
	} {
		tx, err := observer.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, damage)
		require.NoError(t, err)
		_, err = migrate.CheckDatabase(ctx, observer.PgConn())
		require.ErrorIs(t, err, migrate.ErrSchemaMismatch, damage)
		require.NoError(t, tx.Rollback(ctx))
	}
	exec("DELETE FROM switchover_log WHERE id=5")
	rejected()
	exec("DELETE FROM switchover_log WHERE id>1")
	exec("UPDATE switchover_state SET current_state='use_next_db'")
	rejected()
	exec("UPDATE switchover_state SET current_state='idle'")
	advance(len(migrate.Names()))
	require.NoError(t, m.VerifyAll(ctx))
	cfg, err := db.PoolConfig()
	require.NoError(t, err)
	cfg.MaxConns = 1
	pool, err := NewApplicationPool(ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()
	admin := managementDB(cfg.ConnConfig)
	defer admin.Close()
	admin.SetMaxOpenConns(1)
	var pid, again int
	require.NoError(t, pool.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid))
	require.NoError(t, pool.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&again))
	require.Equal(t, pid, again)
	require.NoError(t, admin.PingContext(ctx))
	listener := func() error {
		c, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig)
		if err != nil {
			return err
		}
		return c.Close(ctx)
	}
	require.NoError(t, listener())
	exec("CREATE TABLE admission_witness(id int)")
	const write = "INSERT INTO admission_witness VALUES (1)"
	_, err = pool.Exec(ctx, write)
	require.NoError(t, err)
	_, err = admin.ExecContext(ctx, write)
	require.NoError(t, err)
	for _, state := range []string{"use_next_db", "in_progress"} {
		_, err = observer.Exec(ctx, "UPDATE switchover_state SET current_state=$1", state)
		require.NoError(t, err)
		rejected()
		for range 2 {
			_, err = pool.Exec(ctx, write)
			require.ErrorIs(t, err, migrate.ErrSchemaMismatch)
			_, err = admin.ExecContext(ctx, write)
			require.ErrorIs(t, err, migrate.ErrSchemaMismatch)
			require.ErrorIs(t, listener(), migrate.ErrSchemaMismatch)
		}
		var intact bool
		require.NoError(t, observer.QueryRow(ctx, `SELECT (SELECT count(*) FROM admission_witness)=2
   AND (SELECT count(*) FROM switchover_log)=1 AND (SELECT current_state::text FROM switchover_state)=$1`, state).Scan(&intact))
		require.True(t, intact)
		exec("UPDATE switchover_state SET current_state='idle'")
		require.NoError(t, pool.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&again))
		require.NotEqual(t, pid, again)
		pid = again
		require.NoError(t, admin.PingContext(ctx))
		require.NoError(t, listener())
	}
	for _, payload := range []string{`{"Type":"done"}`, `{"Type":"pause"}`, `{"Type":null}`, `{"Type":"unknown"}`} {
		_, err = observer.Exec(ctx, `INSERT INTO switchover_log(id,data)
 SELECT ord, jsonb_set(data,'{ID}',to_jsonb(gen_random_uuid())) || CASE WHEN ord=2 THEN $1::jsonb ELSE '{}' END
 FROM switchover_log, (VALUES (2),(3)) e(ord) WHERE id=1`, payload)
		require.NoError(t, err)
		rejected()
		for range 2 {
			_, err = pool.Exec(ctx, write)
			require.ErrorIs(t, err, migrate.ErrSchemaMismatch)
			_, err = admin.ExecContext(ctx, write)
			require.ErrorIs(t, err, migrate.ErrSchemaMismatch)
			require.ErrorIs(t, listener(), migrate.ErrSchemaMismatch)
		}
		var unchanged bool
		require.NoError(t, observer.QueryRow(ctx, `SELECT (SELECT count(*) FROM admission_witness)=2
 AND (SELECT count(*) FROM switchover_log)=3 AND (SELECT data @> $1::jsonb FROM switchover_log WHERE id=2)
 AND (SELECT current_state='idle' FROM switchover_state)`, payload).Scan(&unchanged))
		require.True(t, unchanged)
		exec("DELETE FROM switchover_log WHERE id>1")
		require.NoError(t, pool.Ping(ctx))
		require.NoError(t, admin.PingContext(ctx))
		require.NoError(t, listener())
	}
	// A session without permission to read the marker must not proceed.
	tx, err := observer.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, "SET LOCAL ROLE pg_read_all_stats")
	require.NoError(t, err)
	_, err = migrate.CheckDatabase(ctx, observer.PgConn())
	var denied *pgconn.PgError
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code)
	require.NoError(t, tx.Rollback(ctx))
	// Preserve the instance policy when simulating a physical connection error.
	broken := migrate.Connector(func(ctx context.Context) (*pgx.Conn, error) {
		c, err := db.Connect(ctx)
		if err != nil {
			return nil, err
		}
		_ = c.Close(ctx)
		return c, nil
	})
	n, err := broken.ApplyAll(ctx)
	require.Error(t, err)
	require.Zero(t, n)
	exec("DELETE FROM switchover_log")
	exec("UPDATE switchover_state SET db_id=gen_random_uuid()")
	require.ErrorContains(t, pool.Ping(ctx), "identity changed")
	require.ErrorContains(t, admin.PingContext(ctx), "identity changed")
	require.ErrorContains(t, listener(), "identity changed")
	for _, damage := range []string{
		"CREATE TABLE change_log (id bigint)",
		"CREATE FUNCTION fn_process_change_log() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'",
		"ALTER TABLE users DISABLE TRIGGER USER",
		"ALTER TABLE switchover_state ENABLE ROW LEVEL SECURITY",
		"UPDATE switchover_state SET db_id='00000000-0000-0000-0000-000000000000'",
		"DELETE FROM switchover_state",
		"DROP TABLE switchover_log",
		"ALTER TABLE switchover_state DROP CONSTRAINT switchover_state_ok_check",
		"DROP TABLE switchover_state",
	} {
		tx, err := observer.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, damage)
		require.NoError(t, err)
		_, err = migrate.CheckDatabase(ctx, observer.PgConn())
		require.ErrorIs(t, err, migrate.ErrSchemaMismatch, damage)
		require.NoError(t, tx.Rollback(ctx))
	}
	require.NoError(t, m.VerifyAll(ctx))
}
