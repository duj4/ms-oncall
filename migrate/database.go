package migrate

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
)

// These markers are part of immutable history. A missing marker is expected
// only before its introduction. Inspect the catalog before reading the row:
// a view, inheritance or a row policy could hide an unsafe database.
const databaseCatalog = `
WITH objects AS (
 SELECT to_regclass('public.switchover_state') AS state,
        to_regtype('public.enum_switchover_state') AS typ,
        to_regclass('public.switchover_log') AS log,
        $1::integer AS pos
)
SELECT current_schema()='public'
 AND current_setting('session_replication_role')='origin'
 AND (state IS NOT NULL)=(pos>=150) AND (typ IS NOT NULL)=(pos>=150)
 AND (log IS NOT NULL)=(pos>=227)
 AND (pos<227 OR (
   EXISTS (SELECT FROM pg_catalog.pg_index WHERE indrelid=log AND indisprimary AND indisvalid AND indkey::text='1')
   AND (SELECT array_agg(attname::text ORDER BY attnum) FROM pg_catalog.pg_attribute
     WHERE attrelid=log AND attnum>0 AND attnotnull AND NOT attisdropped)
       = ARRAY['id','timestamp','data']
   AND (SELECT array_agg(atttypid ORDER BY attnum) FROM pg_catalog.pg_attribute
     WHERE attrelid=log AND attnum>0 AND NOT attisdropped)
       = ARRAY['bigint'::regtype::oid,'timestamptz'::regtype::oid,'jsonb'::regtype::oid]
 ))
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_class c
   WHERE c.relname IN ('switchover_state','switchover_log')
   AND NOT pg_catalog.pg_is_other_temp_schema(c.relnamespace)
   AND (c.relnamespace<>'public'::regnamespace OR c.relkind<>'r' OR c.relpersistence<>'p'
     OR c.relrowsecurity OR c.relhassubclass OR c.relispartition OR c.relhasrules))
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
   WHERE c.relnamespace='public'::regnamespace AND NOT t.tgisinternal
     AND (t.tgenabled NOT IN ('O','A') OR starts_with(t.tgname,'zz_99_change_log_') OR t.tgrelid=state))
 AND to_regprocedure('public.fn_process_change_log()') IS NULL
 AND (to_regclass('public.change_log') IS NOT NULL)=(pos BETWEEN 152 AND 180)
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('public.change_log') AND relrowsecurity)
 AND (pos<150 OR (
   (SELECT array_agg(enumlabel::text ORDER BY enumsortorder) FROM pg_catalog.pg_enum
     WHERE enumtypid=typ) = ARRAY['idle','in_progress','use_next_db']
   AND EXISTS (SELECT FROM pg_catalog.pg_index WHERE indrelid=state AND indisprimary AND indisvalid AND indkey::text='1')
   AND EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid=state AND contype='c'
     AND convalidated AND pg_get_expr(conbin,conrelid) IN ('ok','"ok"'))
   AND (SELECT array_agg(atttypid ORDER BY attnum) FROM pg_catalog.pg_attribute
     WHERE attrelid=state AND attnum>0 AND NOT attisdropped)
     = CASE WHEN pos>=227 THEN ARRAY['bool'::regtype::oid,typ::oid,'uuid'::regtype::oid]
       ELSE ARRAY['bool'::regtype::oid,typ::oid] END
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute WHERE attrelid=state AND attnum>0
     AND (attisdropped OR NOT attnotnull OR attname<> (ARRAY['ok','current_state','db_id'])[attnum]))
 ))
FROM objects`

// The old source appended consecutive IDs under an exclusive lock. Accept
// only passive greetings and complete, correlated resets. Execution, pause,
// completion, gaps and unrecognized evidence require operator investigation.
// Never infer that a later reset reversed a transfer. Do not fetch payloads.
const idleHistory = `
 AND (NOT EXISTS (SELECT FROM public.switchover_log) OR (
 WITH events AS (
   SELECT id, data->>'ID' AS msg, data->>'Node' AS node, data->>'AckID' AS ack,
          data->>'Type' AS kind, data->'Data' AS body
   FROM public.switchover_log
 ), controls AS (
   SELECT *, lag(kind) OVER w AS prev, lag(msg) OVER w AS prior_id,
          lead(kind) OVER w AS following, lead(id) OVER w AS end_id
   FROM events WHERE kind <> 'hello' WINDOW w AS (ORDER BY id)
 ), constants AS (
   SELECT '00000000-0000-0000-0000-000000000000' AS none,
          '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AS uuid_pattern
 )
 SELECT (SELECT min(id)=1 AND max(id)=count(*) AND count(DISTINCT msg)=count(*) FROM events)
 AND NOT EXISTS (
   SELECT FROM events e WHERE (msg ~ uuid_pattern AND msg<>none AND node ~ uuid_pattern AND node<>none
     AND kind IN ('hello','cancel','reset','reset-end')
     AND CASE WHEN kind='hello' THEN
       body->>'ID'=node AND body->>'OldID'=db_id::text
       AND body->>'NewID' ~ uuid_pattern AND body->>'NewID' NOT IN (none,db_id::text)
       AND (ack=none OR EXISTS (SELECT FROM controls r WHERE r.kind='reset' AND r.msg=e.ack
                                AND e.id BETWEEN r.id AND r.end_id))
     ELSE body='null'::jsonb END) IS NOT TRUE)
 AND NOT EXISTS (
   SELECT FROM controls c WHERE (CASE kind
     WHEN 'cancel' THEN ack=none AND following='reset'
     WHEN 'reset' THEN ack=none AND prev='cancel' AND following='reset-end'
     WHEN 'reset-end' THEN prev='reset' AND ack=prior_id AND EXISTS (
       SELECT FROM events h WHERE h.kind='hello' AND h.ack=c.ack
         AND h.node=c.node AND h.body->'CanExec'='true'::jsonb)
     END) IS NOT TRUE)
 FROM constants))`

// CheckDatabase returns the logical database ID for business connections.
// It also runs on dedicated connections (including LISTEN), before pgx has
// finished constructing a Conn. No row values are included in diagnostics.
func CheckDatabase(ctx context.Context, conn *pgconn.PgConn) (string, error) {
	return checkDatabase(ctx, conn, len(mustEmbeddedHistory().entries))
}

func checkDatabase(ctx context.Context, c *pgconn.PgConn, pos int) (string, error) {
	r := c.ExecParams(ctx, databaseCatalog, [][]byte{[]byte(strconv.Itoa(pos))}, nil, nil, nil).Read()
	if r.Err != nil {
		return "", fmt.Errorf("inspect database markers: %w", r.Err)
	}
	if len(r.Rows) != 1 || len(r.Rows[0]) != 1 || string(r.Rows[0][0]) != "t" {
		return "", fmt.Errorf("%w: untrusted database markers", ErrSchemaMismatch)
	}
	if pos < 150 {
		return "", nil
	}
	const idle = " FROM public.switchover_state WHERE ok AND current_state='idle'"
	query := "SELECT 'idle'" + idle
	if pos >= 227 {
		query = "SELECT db_id::text" + idle + " AND db_id <> '00000000-0000-0000-0000-000000000000'" + idleHistory
	}
	if pos >= 152 && pos <= 180 {
		// A nonempty historic change log would otherwise be destroyed by 181.
		query += " AND NOT EXISTS (SELECT FROM public.change_log)"
	}
	r = c.ExecParams(ctx, query, nil, nil, nil, nil).Read()
	if r.Err != nil {
		return "", fmt.Errorf("check database state: %w", r.Err)
	}
	if len(r.Rows) != 1 || len(r.Rows[0]) != 1 || len(r.Rows[0][0]) == 0 {
		return "", fmt.Errorf("%w: database is inactive or unsafe", ErrSchemaMismatch)
	}
	return string(r.Rows[0][0]), nil
}
