package migrate

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Only the migration session inspects the old tables. Validate their shape
// before reading any data, both at entry and under the final table locks.
// RESTRICT alone would silently remove e.g. an owned sequence or trigger.
const retirementCatalog = `
WITH objects AS (
 SELECT to_regclass('public.switchover_state') AS state,
        to_regtype('public.enum_switchover_state') AS typ,
        to_regclass('public.switchover_log') AS log,
        $1::integer AS pos
), tables AS (
 SELECT c.* FROM pg_catalog.pg_class c, objects WHERE c.oid IN (state,log)
), storage AS (
 SELECT reltoastrelid AS oid FROM tables WHERE reltoastrelid<>0
 UNION ALL
 SELECT indexrelid FROM pg_catalog.pg_index
 WHERE indrelid IN (SELECT oid FROM tables UNION ALL SELECT reltoastrelid FROM tables)
), types AS (
 SELECT t.* FROM pg_catalog.pg_type t, objects
 WHERE t.oid=typ OR t.typrelid IN (SELECT oid FROM tables)
), columns AS (
 SELECT a.*, pg_get_expr(d.adbin,d.adrelid) AS def
 FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d
 ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid IN (SELECT oid FROM tables) AND a.attnum>0
)
SELECT current_schema()='public' AND current_setting('session_replication_role')='origin'
 AND (state IS NOT NULL)=(pos>=150) AND (typ IS NOT NULL)=(pos>=150)
 AND (log IS NOT NULL)=(pos>=227)
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_class c
   WHERE c.relname IN ('switchover_state','switchover_log')
     AND NOT pg_catalog.pg_is_other_temp_schema(c.relnamespace)
     AND c.relnamespace<>'public'::regnamespace)
 AND NOT EXISTS (SELECT FROM tables WHERE relkind<>'r' OR relpersistence<>'p'
   OR relrowsecurity OR relforcerowsecurity OR relhassubclass OR relispartition OR relhasrules
   OR relacl IS NOT NULL OR relreplident<>'d')
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits WHERE inhrelid IN (state,log))
 AND NOT EXISTS (SELECT FROM types t LEFT JOIN pg_catalog.pg_type a ON a.oid=t.typarray
   WHERE t.typacl IS NOT NULL OR a.typname IS DISTINCT FROM '_'||t.typname)
 AND NOT EXISTS (SELECT FROM columns WHERE attisdropped OR NOT attnotnull OR attacl IS NOT NULL
   OR attidentity<>'' OR attgenerated<>'' OR attnum>3 OR atttypmod<>-1
   OR attname IS DISTINCT FROM (CASE WHEN attrelid=state THEN ARRAY['ok','current_state','db_id']
     ELSE ARRAY['id','timestamp','data'] END)[attnum]
   OR atttypid IS DISTINCT FROM (CASE WHEN attrelid=state THEN ARRAY['bool'::regtype::oid,typ::oid,'uuid'::regtype::oid]
     ELSE ARRAY['bigint'::regtype::oid,'timestamptz'::regtype::oid,'jsonb'::regtype::oid] END)[attnum]
   OR def IS DISTINCT FROM CASE WHEN attrelid=state AND attnum=3 THEN 'gen_random_uuid()'
     WHEN attrelid=log AND attnum=2 THEN 'now()' END)
 AND (SELECT count(*) FROM columns)=CASE WHEN pos<150 THEN 0 WHEN pos<227 THEN 2 ELSE 6 END
 AND (pos<150 OR (
   (SELECT array_agg(enumlabel::text ORDER BY enumsortorder) FROM pg_catalog.pg_enum
     WHERE enumtypid=typ) = ARRAY['idle','in_progress','use_next_db']
   AND EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid=state AND contype='c'
     AND conname='switchover_state_ok_check' AND NOT connoinherit AND pg_get_expr(conbin,conrelid)='ok')))
 AND (SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid IN (state,log))
   = CASE WHEN pos<150 THEN 0 WHEN pos<227 THEN 2 ELSE 3 END
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid IN (state,log)
   AND (NOT convalidated OR NOT conislocal OR coninhcount<>0 OR conparentid<>0 OR condeferrable OR condeferred
     OR conkey IS DISTINCT FROM ARRAY[1]::smallint[] OR (contype='p' AND NOT connoinherit)))
 AND NOT EXISTS (SELECT FROM tables t WHERE
   (SELECT count(*) FROM pg_catalog.pg_index WHERE indrelid=t.oid)<>1 OR NOT EXISTS (
    SELECT FROM pg_catalog.pg_index i JOIN pg_catalog.pg_constraint k ON k.conindid=i.indexrelid
    WHERE i.indrelid=t.oid AND i.indisprimary AND i.indisvalid AND i.indimmediate
     AND i.indisready AND i.indislive AND i.indkey::text='1' AND k.conrelid=t.oid
     AND i.indoption[0]=0 AND NOT i.indnullsnotdistinct AND k.contype='p' AND k.conname=t.relname||'_pkey'))
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
   WHERE c.relnamespace='public'::regnamespace AND (t.tgrelid IN (state,log)
     OR (NOT t.tgisinternal AND (t.tgenabled NOT IN ('O','A') OR starts_with(t.tgname,'zz_99_change_log_')))))
 AND to_regprocedure('public.fn_process_change_log()') IS NULL
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d WHERE d.deptype='e' AND
   ((d.classid='pg_class'::regclass AND d.objid IN (state,log))
    OR (d.classid='pg_type'::regclass AND d.objid=typ)))
 AND (to_regclass('public.change_log') IS NOT NULL)=(pos BETWEEN 152 AND 180)
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('public.change_log') AND relrowsecurity)
 -- Only the canonical constraints, defaults, row types, arrays and TOAST
 -- storage are owned by these objects. Reject even auto-dropped dependencies.
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
   WHERE d.refclassid='pg_class'::regclass AND d.refobjid IN (state,log)
   AND NOT (
     (d.classid='pg_constraint'::regclass AND EXISTS (SELECT FROM pg_catalog.pg_constraint
       WHERE oid=d.objid AND conrelid=d.refobjid))
     OR (d.classid='pg_attrdef'::regclass AND EXISTS (SELECT FROM pg_catalog.pg_attrdef
       WHERE oid=d.objid AND adrelid=d.refobjid))
     OR (d.deptype='i' AND d.classid='pg_type'::regclass AND d.objid IN (SELECT reltype FROM tables))
     OR (d.deptype='i' AND d.classid='pg_class'::regclass AND d.objid IN (SELECT reltoastrelid FROM tables))))
 -- A regclass literal can reference an index or TOAST relation directly,
 -- without depending on the owning table.
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
   WHERE d.refclassid='pg_class'::regclass AND d.refobjid IN (SELECT oid FROM storage)
   AND NOT (d.classid='pg_class'::regclass AND d.deptype IN ('i','a')
     AND EXISTS (SELECT FROM pg_catalog.pg_index WHERE indexrelid=d.objid AND indrelid=d.refobjid)))
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
   WHERE d.refclassid='pg_type'::regclass AND d.refobjid IN (SELECT oid FROM types UNION SELECT typarray FROM types)
   AND NOT ((d.classid='pg_type'::regclass AND d.deptype='i' AND d.objid IN (SELECT typarray FROM types))
     OR (d.classid='pg_class'::regclass AND d.objid=state AND d.objsubid=2 AND d.refobjid=typ)))
 -- Before the first table exists keep the guard against preinstalled
 -- routines that mention future objects.
 AND (pos>=150 OR NOT EXISTS (SELECT FROM pg_catalog.pg_proc
   WHERE oid>=16384 AND prosrc ~* '\m_?(enum_)?switchover_(state|log)(_pkey)?\M'))
FROM objects`

func checkRetirement(ctx context.Context, conn *pgx.Conn, pos int) error {
	var valid bool
	if err := conn.QueryRow(ctx, retirementCatalog, pos).Scan(&valid); err != nil {
		return fmt.Errorf("inspect legacy database objects: %w", err)
	}
	if !valid {
		return fmt.Errorf("%w: unexpected legacy database objects", ErrSchemaMismatch)
	}
	if pos < 150 {
		return nil
	}
	if err := checkRetirementExpressions(ctx, conn, pos); err != nil {
		return err
	}
	query := `SELECT count(*)=1 AND bool_and(ok AND current_state='idle'`
	if pos >= 227 {
		query += ` AND db_id<>'00000000-0000-0000-0000-000000000000' AND NOT EXISTS (SELECT FROM public.switchover_log)`
	} else if pos >= 152 && pos <= 180 {
		query += ` AND NOT EXISTS (SELECT FROM public.change_log)`
	}
	if err := conn.QueryRow(ctx, query+") FROM public.switchover_state").Scan(&valid); err != nil {
		return fmt.Errorf("inspect legacy database state: %w", err)
	}
	if !valid {
		return fmt.Errorf("%w: unsafe database state or nonempty history, preserve for operator review", ErrSchemaMismatch)
	}
	return nil
}
