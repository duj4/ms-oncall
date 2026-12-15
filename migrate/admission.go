package migrate

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Migration SQL includes unqualified names as well as explicit public names.
// Inspect the catalog (including inaccessible objects), never a visibility-
// filtered list of tables. A private test clock may follow public on the path.
const ledgerCatalog = `
SELECT pg_catalog.to_regclass('public.gorp_migrations') IS NOT NULL,
       pg_catalog.to_regclass('public.ms_oncall_migration_provenance') IS NOT NULL,
       pg_catalog.current_schema() IS NOT DISTINCT FROM 'public'
       AND NOT EXISTS (
           SELECT FROM pg_catalog.pg_class c
           WHERE c.relnamespace = pg_catalog.pg_my_temp_schema()
              OR (NOT pg_catalog.pg_is_other_temp_schema(c.relnamespace)
                  AND c.relname IN ('gorp_migrations','ms_oncall_migration_provenance')
                  AND (c.relnamespace <> 'public'::regnamespace OR c.relkind <> 'r'
                       OR c.relpersistence <> 'p' OR c.relrowsecurity OR c.relhassubclass))
       )
       AND NOT EXISTS (
           SELECT FROM pg_catalog.pg_class c
           WHERE c.oid = pg_catalog.to_regclass('public.gorp_migrations')
             AND (NOT EXISTS (SELECT FROM pg_catalog.pg_index i WHERE i.indrelid=c.oid
                              AND i.indisprimary AND i.indisvalid AND i.indkey::text='1')
               OR (SELECT array_agg(a.attname::text || ':' || a.atttypid::regtype ORDER BY a.attnum)
                   FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
                   IS DISTINCT FROM ARRAY['id:text','applied_at:timestamp with time zone'])
       )`

// A missing or empty execution ledger does not by itself identify a fresh DB.
// Allow an empty historical ledger, its PK and its associated row types.
const emptySchema = `
SELECT NOT EXISTS (
    SELECT FROM pg_catalog.pg_class c WHERE c.relnamespace='public'::regnamespace
      AND c.relname<>'gorp_migrations'
      AND NOT EXISTS (SELECT FROM pg_catalog.pg_index i WHERE i.indexrelid=c.oid
                      AND i.indrelid=to_regclass('public.gorp_migrations') AND i.indisprimary)
) AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc WHERE pronamespace='public'::regnamespace)
  AND NOT EXISTS (SELECT FROM pg_catalog.pg_type WHERE typnamespace='public'::regnamespace
                  AND typname NOT IN ('gorp_migrations','_gorp_migrations'))`

// Check specific known inconsistent states, not arbitrary schema drift.
// These markers remain present after their introduction through the tail.
const prefixSchema = `
SELECT CASE WHEN $1::integer=1 THEN
    EXISTS (SELECT FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass('public.goalert_user')
            AND attname='role' AND atttypid='text'::regtype AND NOT atthasdef AND NOT attisdropped)
    AND to_regclass('public.users') IS NULL
ELSE to_regclass('public.users') IS NOT NULL AND to_regclass('public.goalert_user') IS NULL END
AND (SELECT count(*) FROM pg_catalog.pg_enum
     WHERE enumtypid=to_regtype('public.enum_alert_log_event')
       AND enumlabel IN ('acknowledged','policy_updated','duplicate_suppressed','escalation_request'))
    = CASE WHEN $1>=67 THEN 4 ELSE 0 END
AND (to_regclass('public.auth_subject_delete_audit_events') IS NOT NULL) = ($1>=303)
AND (to_regprocedure('public.auth_subject_delete_event_valid(jsonb)') IS NOT NULL) = ($1>=303)
AND (to_regprocedure('public.auth_subject_delete_append_only()') IS NOT NULL) = ($1>=303)
AND (to_regclass('public.user_session_revoke_audit_events') IS NOT NULL) = ($1>=304)
AND (to_regclass('public.user_session_revoke_audit_details') IS NOT NULL) = ($1>=304)
AND (to_regprocedure('public.user_session_audit_identity()') IS NOT NULL) = ($1>=304)
AND (to_regprocedure('public.user_session_revoke_event_valid(jsonb)') IS NOT NULL) = ($1>=304)
AND EXISTS (SELECT FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass('public.auth_user_sessions')
            AND attname='audit_resource_id' AND NOT attisdropped) = ($1>=304)`

func checkSchema(ctx context.Context, conn *pgx.Conn, applied int) error {
	var valid bool
	var err error
	if applied == 0 {
		err = conn.QueryRow(ctx, emptySchema).Scan(&valid)
	} else {
		err = conn.QueryRow(ctx, prefixSchema, applied).Scan(&valid)
	}
	if err != nil {
		return fmt.Errorf("check migration schema: %w", err)
	}
	if !valid {
		return fmt.Errorf("%w at position %d", ErrSchemaMismatch, applied)
	}
	return nil
}
