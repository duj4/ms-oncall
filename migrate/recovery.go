package migrate

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Check the prefix once under the migration lock. At a nontransactional
// boundary, check just the affected groups. SQL success (especially with IF
// NOT EXISTS) is insufficient evidence for recording a step. Each query
// returns only fixed object names from the contract, never database content.
func checkNonTransactional(ctx context.Context, conn *pgx.Conn, applied, step int) error {
	var checks []string
	switch step {
	case 0:
		checks = []string{enumLabels, rowIDs, changeLog, requiredIndexes, channelReference}
		if applied >= 84 && applied < 137 {
			checks = append(checks, drainedQueue)
		}
		if applied >= 171 {
			checks = append(checks, moduleVersions)
		}
	case 84:
		checks = []string{drainedQueue}
	case 151:
		checks = []string{rowIDs}
	case 152, 164, 180:
		checks = []string{changeLog, rowIDs}
	case 157, 158, 159, 160, 161, 215, 216:
		checks = []string{requiredIndexes}
	case 172, 230, 258:
		checks = []string{enumLabels, moduleVersions}
	case 173:
		checks = []string{enumLabels, channelReference, requiredIndexes}
	default:
		checks = []string{enumLabels}
	}
	for _, query := range checks {
		var object string
		args := []any{applied}
		if query == changeLog {
			body, err := changeLogBody(applied)
			if err != nil {
				return err
			}
			args = append(args, body)
		}
		err := conn.QueryRow(ctx, query, args...).Scan(&object)
		if err == pgx.ErrNoRows {
			continue
		}
		if err != nil {
			return fmt.Errorf("check nontransactional migrations at position %d: %w", applied, err)
		}
		return fmt.Errorf("%w at position %d: check %s", ErrSchemaMismatch, applied, object)
	}
	return nil
}

// Ordinals refer to the logical ordering within a type, independent of OIDs
// and of the numeric representation of enumsortorder. Only the integration
// key type loses 'universal' at 318.
const enumLabels = `
WITH expected(pos, typ, label, ordinal) AS (VALUES
    (67,'enum_alert_log_event','acknowledged',9),
    (67,'enum_alert_log_event','policy_updated',10),
    (67,'enum_alert_log_event','duplicate_suppressed',11),
    (67,'enum_alert_log_event','escalation_request',12),
    (70,'enum_alert_source','email',4),
    (88,'enum_integration_keys_type','email',3),
    (90,'enum_outgoing_messages_type','alert_status_update',4),
    (93,'enum_alert_log_subject_type','heartbeat_monitor',3),
    (96,'enum_limit_type','heartbeat_monitors_per_service',10),
    (102,'enum_limit_type','user_overrides_per_schedule',11),
    (172,'engine_processing_type','cleanup',9),
    (173,'enum_alert_log_subject_type','channel',4),
    (187,'enum_integration_keys_type','site24x7',4),
    (187,'enum_alert_source','site24x7',5),
    (190,'enum_outgoing_messages_status','bundled',7),
    (190,'enum_outgoing_messages_type','alert_notification_bundle',5),
    (190,'enum_outgoing_messages_type','alert_status_update_bundle',6),
    (193,'enum_limit_type','calendar_subscriptions_per_user',12),
    (195,'enum_alert_log_event','no_notification_sent',13),
    (197,'enum_integration_keys_type','prometheusAlertmanager',5),
    (197,'enum_alert_source','prometheusAlertmanager',6),
    (208,'enum_outgoing_messages_type','schedule_on_call_notification',7),
    (212,'enum_user_contact_method_type','WEBHOOK',5),
    (219,'engine_processing_type','metrics',10),
    (228,'enum_user_contact_method_type','SLACK_DM',6),
    (229,'enum_notif_channel_type','WEBHOOK',2),
    (230,'engine_processing_type','compat',11),
    (235,'enum_notif_channel_type','SLACK_USER_GROUP',3),
    (238,'enum_rotation_type','monthly',4),
    (245,'enum_integration_keys_type','universal',6),
    (245,'enum_alert_source','universal',7),
    (249,'enum_user_contact_method_type','DEST',7),
    (249,'enum_notif_channel_type','DEST',4),
    (252,'enum_limit_type','pending_signals_per_service',13),
    (252,'enum_limit_type','pending_signals_per_dest_per_service',14),
    (258,'engine_processing_type','signals',12),
    (259,'enum_outgoing_messages_type','signal_message',8),
    (271,'enum_outgoing_messages_status','read',8)
)
SELECT typ || '.' || label FROM expected
LEFT JOIN pg_catalog.pg_enum e ON e.enumtypid=to_regtype('public.' || typ) AND e.enumlabel=label
WHERE CASE WHEN $1::int < pos OR ($1>=318 AND typ='enum_integration_keys_type' AND label='universal')
    THEN e.oid IS NOT NULL
    ELSE e.oid IS NULL OR ordinal <> 1 + (SELECT count(*) FROM pg_catalog.pg_enum earlier
        WHERE earlier.enumtypid=e.enumtypid AND earlier.enumsortorder < e.enumsortorder)
END LIMIT 1`

// Empty is legal even before 84. Once drained, inserts remain disabled until
// 137 removes the table. Never infer a previous attempt from emptiness.
const drainedQueue = `
SELECT 'process_alerts'::text WHERE $1::int >= 84 AND EXISTS (SELECT FROM public.process_alerts)`

// The change log uses the same BIGSERIAL contract as the row IDs at
// 151, but with a primary key and a shorter lifetime.
const rowIDs = `
WITH targets(tbl) AS (VALUES
    ('auth_basic_users'), ('auth_subjects'),
    ('ep_step_on_call_users'), ('escalation_policy_state'),
    ('rotation_state'), ('schedule_on_call_users'),
    ('twilio_sms_callbacks'), ('twilio_sms_errors'),
    ('twilio_voice_errors'), ('user_favorites'),
    ('user_last_alert_log')
), expected(tbl,key_name,kind,active) AS (
    SELECT tbl, tbl || '_uniq_id', 'u'::"char", $1::int>=151 AND ($1<211 OR tbl<>'user_last_alert_log') FROM targets
    UNION ALL SELECT 'change_log', 'change_log_pkey', 'p', $1 BETWEEN 152 AND 180
)
SELECT tbl || '.id' FROM expected
LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=to_regclass('public.' || tbl)
    AND a.attname='id' AND NOT a.attisdropped
LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
LEFT JOIN pg_catalog.pg_sequence s ON s.seqrelid=to_regclass('public.' || tbl || '_id_seq')
LEFT JOIN pg_catalog.pg_constraint k ON k.conrelid=a.attrelid AND k.conname=key_name
LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=k.conindid
WHERE CASE WHEN NOT active
    THEN ($1=150 AND tbl<>'change_log' AND to_regclass('public.' || tbl) IS NULL) OR a.attnum IS NOT NULL
        OR to_regclass('public.' || tbl || '_id_seq') IS NOT NULL OR to_regclass('public.' || key_name) IS NOT NULL
    ELSE (a.atttypid='bigint'::regtype AND a.attnotnull AND s.seqtypid='bigint'::regtype
        AND s.seqincrement=1 AND s.seqmin=1 AND s.seqmax=9223372036854775807 AND NOT s.seqcycle
        AND pg_get_expr(d.adbin,d.adrelid)=format('nextval(%L::regclass)',s.seqrelid::regclass::text)
        AND EXISTS (SELECT FROM pg_catalog.pg_depend dep
            WHERE dep.classid='pg_class'::regclass AND dep.objid=s.seqrelid AND dep.deptype='a'
              AND dep.refclassid='pg_class'::regclass AND dep.refobjid=a.attrelid AND dep.refobjsubid=a.attnum)
        AND k.contype=kind AND k.convalidated AND NOT k.condeferrable AND k.conkey=ARRAY[a.attnum]
        AND i.indrelid=a.attrelid AND i.indisprimary=(kind='p') AND i.indimmediate AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive) IS NOT TRUE
END LIMIT 1`

// CREATE OR REPLACE can preserve the OID while suppressing all logging.
// The immutable Up at 152 contains a single dollar-quoted function. Match
// its body as stored by PostgreSQL until 181 retires it.
func changeLogBody(applied int) (string, error) {
	if applied < 152 || applied > 180 {
		return "", nil
	}
	plan, err := embeddedPlan()
	if err != nil {
		return "", err
	}
	for _, stmt := range plan[151].Up.statements {
		if strings.Contains(stmt, "CREATE OR REPLACE FUNCTION process_change()") {
			parts := strings.Split(stmt, "$$")
			if len(parts) == 3 {
				return parts[1], nil
			}
		}
	}
	return "", fmt.Errorf("missing change log function definition in migration 152")
}

// Each trigger group in 152 commits separately. Two more are installed
// later. 180 removes all 37 before 181 retires the function and table.
// tgtype includes the UPDATE bit even for UPDATE OF a subset of columns.
// Require ordinary, unrestricted triggers and a function that can write.
const changeLog = `
WITH targets(pos,tbl) AS (VALUES
    (152,'alert_logs'), (152,'alerts'),
    (152,'auth_basic_users'), (152,'auth_nonce'),
    (152,'auth_subjects'), (152,'auth_user_sessions'),
    (152,'config_limits'), (152,'ep_step_on_call_users'),
    (152,'escalation_policies'), (152,'escalation_policy_actions'),
    (152,'escalation_policy_state'), (152,'escalation_policy_steps'),
    (152,'heartbeat_monitors'), (152,'integration_keys'),
    (152,'keyring'), (152,'notification_policy_cycles'),
    (152,'outgoing_messages'), (152,'region_ids'),
    (152,'rotation_participants'), (152,'rotation_state'),
    (152,'rotations'), (152,'schedule_on_call_users'),
    (152,'schedule_rules'), (152,'schedules'),
    (152,'services'), (152,'twilio_sms_callbacks'),
    (152,'twilio_sms_errors'), (152,'twilio_voice_errors'),
    (152,'user_contact_methods'), (152,'user_favorites'),
    (152,'user_last_alert_log'), (152,'user_notification_rules'),
    (152,'user_overrides'), (152,'user_verification_codes'),
    (152,'users'), (164,'labels'),
    (175,'config')
), objects AS (
    SELECT to_regclass('public.change_log') AS rel, to_regprocedure('public.process_change()') AS fn
)
SELECT 'change_log / process_change()' FROM objects
WHERE CASE WHEN $1::int BETWEEN 152 AND 180 THEN
    NOT EXISTS (SELECT FROM pg_catalog.pg_proc WHERE oid=fn AND prorettype='trigger'::regtype
        AND provolatile='v' AND NOT prosecdef AND proconfig IS NULL AND prosrc=$2
        AND prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql'))
    OR NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=rel AND relkind='r' AND relpersistence='p')
    OR (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgfoid=fn)
       <> (SELECT count(*) FROM targets WHERE pos<=$1 AND $1<180)
    OR EXISTS (SELECT FROM pg_catalog.pg_attribute WHERE attrelid=rel AND attnum>0 AND NOT attisdropped
        AND (attnotnull<>(attname IN ('id','op','table_name','row_id')) OR atthasdef<>(attname='id')))
    OR (SELECT array_agg(attname::text || ':' || atttypid::regtype ORDER BY attnum)
        FROM pg_catalog.pg_attribute WHERE attrelid=rel AND attnum>0 AND NOT attisdropped)
       IS DISTINCT FROM ARRAY['id:bigint','op:text','table_name:text','row_id:text','tx_id:bigint','cmd_id:cid','row_data:jsonb']
ELSE rel IS NOT NULL OR fn IS NOT NULL END
UNION ALL
SELECT 'change log trigger on ' || tbl FROM objects CROSS JOIN targets
LEFT JOIN pg_catalog.pg_trigger t ON t.tgrelid=to_regclass('public.' || tbl) AND t.tgname='zz_99_' || tbl || '_change_log'
WHERE CASE WHEN $1 >= pos AND $1 < 180 THEN
    (t.tgfoid=fn AND t.tgtype=29 AND t.tgenabled='O'
     AND cardinality(t.tgattr::smallint[])=0 AND t.tgconstraint=0
     AND t.tgqual IS NULL AND t.tgnargs=0) IS NOT TRUE
ELSE t.oid IS NOT NULL END LIMIT 1`

// Match the single key, table, method and default operator class, with
// no predicate or included columns. Compare the deparsed key, leaving
// physical settings such as fillfactor out of the logical contract.
const requiredIndexes = `
WITH targets(pos,idx,tbl,method,key) AS (VALUES
    (157,'idx_ulal_alert_id','user_last_alert_log','btree','alert_id'),
    (157,'idx_ulal_log_id','user_last_alert_log','btree','log_id'),
    (157,'idx_ulal_next_log_id','user_last_alert_log','btree','next_log_id'),
    (158,'idx_alert_service_id','alerts','btree','service_id'),
    (159,'idx_np_cycle_alert_id','notification_policy_cycles','btree','alert_id'),
    (160,'idx_alert_logs_alert_id','alert_logs','btree','alert_id'),
    (160,'idx_alert_logs_hb_id','alert_logs','btree','sub_hb_monitor_id'),
    (160,'idx_alert_logs_int_id','alert_logs','btree','sub_integration_key_id'),
    (160,'idx_alert_logs_user_id','alert_logs','btree','sub_user_id'),
    (161,'idx_om_alert_log_id','outgoing_messages','btree','alert_log_id'),
    (161,'idx_om_vcode_id','outgoing_messages','btree','user_verification_code_id'),
    (173,'idx_alert_logs_channel_id','alert_logs','btree','sub_channel_id'),
    (215,'idx_search_alerts_summary_eng','alerts','gin','summary'),
    (215,'idx_search_escalation_policies_desc_eng','escalation_policies','gin','description'),
    (215,'idx_search_escalation_policies_name_eng','escalation_policies','gin','name'),
    (215,'idx_search_rotations_desc_eng','rotations','gin','description'),
    (215,'idx_search_rotations_name_eng','rotations','gin','name'),
    (215,'idx_search_schedules_desc_eng','schedules','gin','description'),
    (215,'idx_search_schedules_name_eng','schedules','gin','name'),
    (215,'idx_search_services_desc_eng','services','gin','description'),
    (215,'idx_search_services_name_eng','services','gin','name'),
    (215,'idx_search_users_name_eng','users','gin','name'),
    (216,'idx_sched_oncall_times','schedule_on_call_users','spgist','tstzrange(start_time, end_time)')
)
SELECT idx FROM targets
LEFT JOIN pg_catalog.pg_class c ON c.oid=to_regclass('public.' || idx)
LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
LEFT JOIN pg_catalog.pg_am am ON am.oid=c.relam
LEFT JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[0]
WHERE CASE WHEN $1::int < pos OR ($1>=211 AND pos=157) THEN c.oid IS NOT NULL
ELSE (c.relkind='i' AND i.indrelid=to_regclass('public.' || tbl)
    AND i.indisvalid AND i.indisready AND i.indislive
    AND am.amname=method AND op.opcmethod=am.oid AND op.opcdefault
    AND NOT i.indisunique AND NOT i.indisexclusion AND i.indnatts=1 AND i.indpred IS NULL AND i.indoption[0]=0
    AND pg_get_indexdef(i.indexrelid,1,false)=
        CASE WHEN method='gin' THEN format($expr$to_tsvector('english'::regconfig, replace(lower(%I), '.'::text, ' '::text))$expr$,key)
        ELSE key END) IS NOT TRUE END LIMIT 1`

// 202 drops the foreign key but keeps the column and index.
const channelReference = `
SELECT 'alert_logs.sub_channel_id' FROM (SELECT to_regclass('public.alert_logs') AS rel) r
LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=rel AND a.attname='sub_channel_id' AND NOT a.attisdropped
LEFT JOIN pg_catalog.pg_constraint k ON k.conrelid=rel AND k.conname='alert_logs_sub_channel_id_fkey'
WHERE CASE WHEN $1::int < 173 THEN a.attnum IS NOT NULL OR k.oid IS NOT NULL
ELSE (a.atttypid='uuid'::regtype AND NOT a.attnotnull AND NOT a.atthasdef AND
    CASE WHEN $1>=202 THEN k.oid IS NULL ELSE
        k.contype='f' AND k.convalidated AND NOT k.condeferrable
        AND k.confdeltype='n' AND k.confupdtype='a' AND k.conkey=ARRAY[a.attnum]
        AND NOT EXISTS (SELECT FROM pg_catalog.pg_trigger t WHERE t.tgconstraint=k.oid AND t.tgenabled<>'O')
        AND k.confrelid=to_regclass('public.notification_channels')
        AND k.confkey=ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=k.confrelid AND attname='id')]
    END) IS NOT TRUE END`

// None of these versions change through 322. Check only their known
// lifetimes, leaving runtime state alone. 319 removes two rows but keeps
// the corresponding enum labels. Extend the ranges on future version bumps.
const moduleVersions = `
SELECT 'engine_processing_versions.' || label
FROM (VALUES (172,'cleanup'),(230,'compat'),(258,'signals')) AS expected(pos,label)
LEFT JOIN public.engine_processing_versions v ON v.type_id::text=label
GROUP BY pos,label
HAVING CASE WHEN $1::int < pos OR ($1>=319 AND pos<>172) THEN count(v.type_id)<>0
ELSE count(v.type_id)<>1 OR ($1<=322 AND min(v.version) IS DISTINCT FROM 1) END LIMIT 1`
