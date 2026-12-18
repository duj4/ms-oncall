package smoke

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/migratetest"
)

// These stable keys belong to synthetic users, contacts and rules. Use the
// same business inputs on the chain, prefix upgrades and new installations.
const campaignPeople = `
 INSERT INTO users(id,name,role,email,bio) VALUES
 ('00000000-0000-4000-8000-000000000001','Alpha','admin','alpha@example.invalid',''),
 ('00000000-0000-4000-8000-000000000002','Beta','admin','beta@example.invalid','null');
 INSERT INTO user_contact_methods(id,user_id,name,type,value) VALUES
 ('00000000-0000-4000-8000-000000000011','00000000-0000-4000-8000-000000000001','Mobile','SMS','+12025550101'),
 ('00000000-0000-4000-8000-000000000012','00000000-0000-4000-8000-000000000001','Office','VOICE','+12025550101'),
 ('00000000-0000-4000-8000-000000000013','00000000-0000-4000-8000-000000000002','Backup','SMS','+12025550102');
 INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes,created_at) VALUES
 ('00000000-0000-4000-8000-000000000021','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000011',0,'2020-01-01 01:02:03.123456Z'),
 ('00000000-0000-4000-8000-000000000022','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000012',1,'2020-01-01 01:02:03.123457Z');`

const campaignStatus = `UPDATE users SET alert_status_log_contact_method_id='00000000-0000-4000-8000-000000000012'
 WHERE id='00000000-0000-4000-8000-000000000001';`

const campaignWebhook = `INSERT INTO user_contact_methods(id,user_id,name,type,value)
 VALUES ('00000000-0000-4000-8000-000000000014','00000000-0000-4000-8000-000000000002','Hook','WEBHOOK','https://example.invalid/hook');`

func campaignExec(t *testing.T, c *pgx.Conn, sql string) {
	t.Helper()
	_, err := c.Exec(t.Context(), sql)
	require.NoError(t, err)
}

func campaignRows(t *testing.T, c *pgx.Conn, query string) [][sha256.Size]byte {
	t.Helper()
	rows, err := c.Query(t.Context(), query, pgx.QueryExecModeDescribeExec)
	require.NoError(t, err)
	return migratetest.ReadRows(t, rows)
}

// Expected rows are typed independently. Comparing multisets also rejects
// unexpected rows, including duplicates of a valid row.
func expectRows(t *testing.T, c *pgx.Conn, actual, expected string) {
	t.Helper()
	require.Equal(t, campaignRows(t, c, expected), campaignRows(t, c, actual), actual)
}

func checkPeople(t *testing.T, c *pgx.Conn, pos int) {
	t.Helper()
	if pos < 48 {
		return
	}
	checkPeopleColumns(t, c, pos)
	expectRows(t, c, `SELECT id,name,role,email,bio FROM users`, `VALUES
 ('00000000-0000-4000-8000-000000000001'::uuid,'Alpha','admin'::enum_user_role,'alpha@example.invalid',''),
 ('00000000-0000-4000-8000-000000000002','Beta','admin','beta@example.invalid','null')`)
	expectRows(t, c, `SELECT id,user_id,contact_method_id,delay_minutes,created_at FROM user_notification_rules`, `VALUES
 ('00000000-0000-4000-8000-000000000021'::uuid,'00000000-0000-4000-8000-000000000001'::uuid,'00000000-0000-4000-8000-000000000011'::uuid,0,'2020-01-01 01:02:03.123456Z'::timestamptz),
 ('00000000-0000-4000-8000-000000000022','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000012',1,'2020-01-01 01:02:03.123457Z')`)
	contacts := `VALUES
 ('00000000-0000-4000-8000-000000000011'::uuid,'00000000-0000-4000-8000-000000000001'::uuid,'Mobile','SMS'::enum_user_contact_method_type,'+12025550101',false),
 ('00000000-0000-4000-8000-000000000012','00000000-0000-4000-8000-000000000001','Office','VOICE','+12025550101',false),
 ('00000000-0000-4000-8000-000000000013','00000000-0000-4000-8000-000000000002','Backup','SMS','+12025550102',false)`
	if pos >= 315 {
		contacts += `,('00000000-0000-4000-8000-000000000014','00000000-0000-4000-8000-000000000002','Hook','WEBHOOK','https://example.invalid/hook',false)`
	}
	expectRows(t, c, "SELECT id,user_id,name,type,value,disabled FROM user_contact_methods", contacts)
	if pos >= 250 {
		dest := `VALUES ('Mobile','{"Type":"builtin-twilio-sms","Args":{"phone_number":"+12025550101"}}'::jsonb),
  ('Office','{"Type":"builtin-twilio-voice","Args":{"phone_number":"+12025550101"}}'),
  ('Backup','{"Type":"builtin-twilio-sms","Args":{"phone_number":"+12025550102"}}')`
		if pos < 255 {
			dest = strings.ReplaceAll(dest, "phone_number", "phone-number")
		}
		if pos >= 315 {
			dest += `,('Hook','{"Type":"builtin-webhook","Args":{"webhook_url":"https://example.invalid/hook"}}')`
		}
		expectRows(t, c, "SELECT name,dest FROM user_contact_methods", dest)
	}
	if pos == 91 {
		campaignCheck(t, c, "SELECT bool_and(alert_status_log_contact_method_id IS NULL) FROM users")
	}
	for start, condition := range map[int]string{
		49: "avatar_url=''", 92: `alert_status_log_contact_method_id IS NOT DISTINCT FROM
    CASE WHEN name='Alpha' THEN '00000000-0000-4000-8000-000000000012'::uuid END`,
		314: "personal_key_authority_version=1",
	} {
		if pos >= start {
			campaignCheck(t, c, "SELECT NOT EXISTS(SELECT FROM users WHERE ("+condition+") IS NOT TRUE)")
		}
	}
	for start, condition := range map[int]string{
		98: "last_test_verify_at IS NULL", 196: "metadata IS NULL", 233: "enable_status_updates=(name='Office')",
		234: "pending=(name='Hook')", 288: fmt.Sprintf("private=(name='Hook' AND %t)", pos >= 317),
		316: "ROW(directory_verified_at,directory_purpose,directory_grant_home,directory_authority_version) IS NULL",
	} {
		if pos >= start {
			campaignCheck(t, c, "SELECT NOT EXISTS(SELECT FROM user_contact_methods WHERE ("+condition+") IS NOT TRUE)")
		}
	}
}

// Milestones encode the expected version, not a delta from observed state.
var engineMilestones = map[string][]int{
	"escalation": {119, 120, 171, 225}, "np_cycle": {119, 120}, "verify": {119, 184},
	"heartbeat": {119, 268}, "rotation": {119, 203}, "schedule": {119, 162, 205},
	"message":       {119, 133, 145, 166, 171, 176, 189, 209, 213, 257, 272},
	"status_update": {119, 210, 211, 233, 241}, "cleanup": {172}, "metrics": {220, 221, 224},
	"compat": {230}, "signals": {258},
}

func checkSeeds(t *testing.T, c *pgx.Conn, pos int) {
	t.Helper()
	check := func(q string, want map[string]int) {
		rows, err := c.Query(t.Context(), q)
		require.NoError(t, err)
		defer rows.Close()
		got := map[string]int{}
		for rows.Next() {
			var name string
			var value int
			require.NoError(t, rows.Scan(&name, &value))
			require.NotContains(t, got, name)
			got[name] = value
		}
		require.NoError(t, rows.Err())
		require.Equal(t, want, got)
	}
	if pos >= 14 && pos < 141 {
		campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(action='notifications' AND client_id IS NULL AND last_action_time::timestamptz=
 (SELECT applied_at FROM gorp_migrations WHERE id='20170607103917-throttle.sql')) FROM throttle`)
	}
	if pos == 211 {
		campaignCheck(t, c, "SELECT to_regclass('public.user_last_alert_log_id_seq') IS NULL")
	}
	if pos == 223 {
		campaignCheck(t, c, "SELECT to_regclass('public.daily_alert_metrics_id_seq') IS NULL")
	}
	if pos == 319 {
		campaignCheck(t, c, "SELECT to_regclass('public.pending_signals_id_seq') IS NULL")
	}
	if pos == 181 {
		campaignCheck(t, c, "SELECT to_regclass('public.change_log_id_seq') IS NULL")
	}
	if pos >= 119 {
		versions := map[string]int{}
		for key, steps := range engineMilestones {
			for _, step := range steps {
				if step <= pos {
					versions[key]++
				}
			}
		}
		if pos >= 319 {
			delete(versions, "compat")
			delete(versions, "signals")
		}
		check("SELECT type_id::text,version FROM engine_processing_versions", versions)
	}
	if pos >= 220 {
		campaignCheck(t, c, "SELECT bool_and(state='{}'::jsonb) FROM engine_processing_versions")
	}
	if pos >= 150 && pos < 323 {
		campaignCheck(t, c, "SELECT count(*)=1 AND bool_and(ok AND current_state='idle') FROM switchover_state")
	}
	if pos >= 186 {
		limits := map[string]int{"notification_rules_per_user": 15, "contact_methods_per_user": 10, "ep_steps_per_policy": 10,
			"ep_actions_per_step": 20, "participants_per_rotation": 50, "rules_per_schedule": 30, "integration_keys_per_service": 30,
			"unacked_alerts_per_service": 200, "targets_per_schedule": 10, "heartbeat_monitors_per_service": 30, "user_overrides_per_schedule": 35}
		if pos >= 194 {
			limits["calendar_subscriptions_per_user"] = 15
		}
		if pos >= 253 && pos < 319 {
			limits["pending_signals_per_service"] = 50
			limits["pending_signals_per_dest_per_service"] = 5
		}
		check("SELECT id::text,max FROM config_limits", limits)
	}
	if pos >= 276 {
		campaignCheck(t, c, `SELECT o.created_at BETWEEN m.applied_at AND coalesce(n.applied_at,clock_timestamp())
 FROM organizations o CROSS JOIN ms_oncall_migration_provenance m LEFT JOIN ms_oncall_migration_provenance n ON n.canonical_position=277
 WHERE m.canonical_position=276 AND o.classification='DEFAULT'`)
		campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(id='296e2656-7221-53fe-bd0a-832d24ccfd03'
   AND canonical_name='ms-oncall.default' AND classification='DEFAULT' AND display_name='Default Organization'
   AND created_at=updated_at AND isfinite(created_at)) FROM organizations`)
		if pos < 280 {
			campaignCheck(t, c, "SELECT lifecycle='ACTIVE' FROM organizations")
		}
	}
	if pos >= 313 {
		campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(singleton AND after_expiration='-infinity' AND after_key='00000000-0000-0000-0000-000000000000') FROM integration_key_expiry_scan`)
	}
	if pos >= 315 {
		campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(singleton AND after_expiration='1970-01-01Z' AND after_key='00000000-0000-0000-0000-000000000000') FROM personal_key_expiry_scan`)
	}
	if pos >= 316 {
		campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(singleton AND NOT enabled AND allowed_work_domains='{}' AND revision=1) FROM on_call_directory_platform_settings`)
	}
}

// Only tables with a separately checked business transition may change.
// New sequences start uncalled. No business insert here needs a sequence.
func checkRowDelta(t *testing.T, c *pgx.Conn, pos int, before, after migratetest.State) {
	t.Helper()
	allowed := map[string]bool{
		"public.throttle":                   pos == 14 || pos == 30 || pos == 45 || pos == 141,
		"public.change_log_id_seq":          pos == 181,
		"public.pending_signals_id_seq":     pos == 319,
		"public.daily_alert_metrics_id_seq": pos == 223,
		"public.user_last_alert_log_id_seq": pos == 211,
		"public.gorp_migrations":            true, "public.ms_oncall_migration_provenance": pos >= 275,
		"public.users":                       pos == 48 || pos == 49 || pos == 91 || pos == 92 || pos == 314 || pos == 321,
		"public.user_contact_methods":        pos == 48 || pos == 98 || pos == 196 || pos == 233 || pos == 234 || pos == 250 || pos == 255 || pos == 288 || pos == 315 || pos == 316 || pos == 317 || pos == 321,
		"public.user_notification_rules":     pos == 48,
		"public.switchover_state":            pos == 150 || pos == 227 || pos == 323,
		"public.config_limits":               pos == 186 || pos == 194 || pos == 253 || pos == 319,
		"public.organizations":               pos == 276 || pos == 280,
		"public.integration_key_expiry_scan": pos == 313, "public.personal_key_expiry_scan": pos == 315,
		"public.on_call_directory_platform_settings": pos == 316,
	}
	for _, steps := range engineMilestones {
		if slices.Contains(steps, pos) || pos == 319 {
			allowed["public.engine_processing_versions"] = true
		}
	}
	for name := range before {
		if strings.HasPrefix(name, "public.") && !allowed[name] && len(before[name]) != 0 {
			require.Equal(t, before[name], after[name], "unexpected change to %s", name)
		}
	}
	for name, rows := range after {
		if !strings.HasPrefix(name, "public.") || allowed[name] || len(rows) == 0 || len(before[name]) > 0 {
			continue
		}
		identifier := pgx.Identifier{"public", strings.TrimPrefix(name, "public.")}.Sanitize()
		var sequence bool
		require.NoError(t, c.QueryRow(t.Context(), "SELECT relkind='S' FROM pg_class WHERE oid=$1::regclass", identifier).Scan(&sequence))
		require.True(t, sequence, "unexpected rows in %s", name)
		campaignCheck(t, c, "SELECT NOT is_called AND last_value=1 FROM "+identifier)
	}
}

// The static transition predicates cover the changed object. Check live
// constraints and the continuing relationships as the catalog evolves.
func checkRelations(t *testing.T, c *pgx.Conn, pos int) {
	t.Helper()
	campaignCheck(t, c, `SELECT NOT EXISTS (SELECT FROM pg_constraint
   WHERE connamespace='public'::regnamespace AND NOT convalidated)
  AND NOT EXISTS (SELECT FROM pg_index i JOIN pg_class p ON p.oid=i.indexrelid
   WHERE p.relnamespace='public'::regnamespace AND NOT (i.indisvalid AND i.indisready AND i.indislive))
  AND NOT EXISTS (SELECT FROM pg_trigger t JOIN pg_class p ON p.oid=t.tgrelid
   WHERE p.relnamespace='public'::regnamespace AND t.tgenabled='D')`)
	if pos < 3 {
		return
	}
	campaignCheck(t, c, `SELECT count(*)=3 FROM pg_constraint
 WHERE contype='f' AND confdeltype='c' AND (conrelid,confrelid,pg_get_constraintdef(oid)) IN (
 ('user_contact_methods'::regclass,'users'::regclass,'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE'),
 ('user_notification_rules'::regclass,'users'::regclass,'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE'),
 ('user_notification_rules'::regclass,'user_contact_methods'::regclass,'FOREIGN KEY (contact_method_id) REFERENCES user_contact_methods(id) ON DELETE CASCADE'))`)
	campaignCheck(t, c, `SELECT count(*)=3 FROM pg_constraint WHERE contype='p' AND pg_get_constraintdef(oid)='PRIMARY KEY (id)'
  AND conrelid IN ('users'::regclass,'user_contact_methods'::regclass,'user_notification_rules'::regclass)`)
	if pos >= 28 {
		campaignCheck(t, c, `SELECT EXISTS(SELECT FROM pg_constraint WHERE conrelid='user_notification_rules'::regclass AND pg_get_constraintdef(oid)='UNIQUE (contact_method_id, delay_minutes)')`)
	}
	if pos >= 91 {
		campaignCheck(t, c, fmt.Sprintf(`SELECT confdeltype='n' AND condeferrable=%t AND confrelid='user_contact_methods'::regclass
 FROM pg_constraint WHERE conrelid='users'::regclass AND conname='users_alert_status_log_contact_method_id_fkey'`, pos >= 154))
	}
	if pos >= 234 {
		campaignCheck(t, c, `SELECT attnotnull AND pg_get_expr(adbin,adrelid)='true' FROM pg_attribute
 JOIN pg_attrdef ON adrelid=attrelid AND adnum=attnum WHERE attrelid='user_contact_methods'::regclass AND attname='pending'`)
	}
	if pos >= 250 {
		campaignCheck(t, c, `SELECT EXISTS(SELECT FROM pg_constraint WHERE conrelid='user_contact_methods'::regclass AND pg_get_constraintdef(oid)='UNIQUE (dest)')`)
	}
	if pos >= 281 {
		campaignCheck(t, c, `SELECT count(*)=4 FROM pg_constraint WHERE conrelid IN ('services'::regclass,'escalation_policies'::regclass,'schedules'::regclass,'rotations'::regclass)
 AND confrelid='normal_organizations'::regclass AND confdeltype='r' AND confupdtype='r'`)
	}
}

func checkGenerated(t *testing.T, c *pgx.Conn, pos int, prior map[string]string) map[string]string {
	t.Helper()
	if pos < 227 {
		return nil
	}
	defaults := 0
	if pos < 323 {
		defaults++
	}
	if pos >= 316 {
		defaults++
	}
	if pos >= 321 {
		defaults += 2
	}
	campaignCheck(t, c, fmt.Sprintf(`SELECT count(*)=%d FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE (a.attrelid,a.attname) IN ((to_regclass('switchover_state'),'db_id'),('user_contact_methods'::regclass,'directory_target_version'),
 ('user_contact_methods'::regclass,'contact_response_version'),('users'::regclass,'membership_response_version'))
 AND a.atttypid='uuid'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='gen_random_uuid()'`, defaults))
	q := `SELECT NULL::text AS k, NULL::uuid AS v WHERE false`
	count := 0
	if pos < 323 {
		q = `SELECT 'database' AS k,db_id AS v FROM switchover_state`
		count++
	}
	if pos >= 316 {
		q += ` UNION ALL SELECT 'directory:'||id,directory_target_version FROM user_contact_methods`
		count += 4
	}
	if pos >= 321 {
		q += ` UNION ALL SELECT 'contact:'||id,contact_response_version FROM user_contact_methods
 UNION ALL SELECT 'member:'||id,membership_response_version FROM users`
		count += 6
	}
	rows, err := c.Query(t.Context(), "SELECT k,v::text FROM ("+q+") versions")
	require.NoError(t, err)
	defer rows.Close()
	values, seen := map[string]string{}, map[string]bool{}
	for rows.Next() {
		var k, v string
		require.NoError(t, rows.Scan(&k, &v))
		require.NotContains(t, values, k)
		require.NotContains(t, seen, v)
		require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, v)
		values[k], seen[v] = v, true
	}
	require.NoError(t, rows.Err())
	require.Len(t, values, count)
	for k, v := range prior {
		if k == "database" && pos >= 323 {
			require.NotContains(t, values, k)
			continue
		}
		require.Equal(t, v, values[k], k)
	}
	return values
}

func campaignClock(t *testing.T, c *pgx.Conn) time.Time {
	t.Helper()
	var now time.Time
	require.NoError(t, c.QueryRow(t.Context(), "SELECT clock_timestamp()").Scan(&now))
	return now
}

// The wire values below are all built-in PostgreSQL types. Generated
// versions are bound to their keys locally by checkGenerated.
func tailBusiness(t *testing.T, c *pgx.Conn) migratetest.State {
	t.Helper()
	checkPeople(t, c, 323)
	checkSeeds(t, c, 323)
	checkRelations(t, c, 323)
	checkGenerated(t, c, 323, nil)
	return migratetest.State{
		"users": campaignRows(t, c, `SELECT id,name,bio,email,avatar_url,role::text,alert_status_log_contact_method_id,personal_key_authority_version FROM users`),
		"contacts": campaignRows(t, c, `SELECT id,user_id,name,type::text,value,disabled,enable_status_updates,pending,private,dest,metadata,last_test_verify_at,
   directory_verified_at,directory_purpose,directory_grant_home,directory_authority_version FROM user_contact_methods`),
		"rules":    campaignRows(t, c, `SELECT id,user_id,contact_method_id,created_at,delay_minutes FROM user_notification_rules`),
		"home":     campaignRows(t, c, `SELECT id,classification::text,canonical_name,display_name FROM organizations`),
		"settings": campaignRows(t, c, `SELECT singleton,enabled,allowed_work_domains,revision FROM on_call_directory_platform_settings`),
	}
}

// Exercise insert defaults before creating the equivalent verified contacts.
func seedCurrent(t *testing.T, c *pgx.Conn) {
	t.Helper()
	campaignExec(t, c, campaignPeople+campaignStatus+campaignWebhook)
	campaignCheck(t, c, `SELECT count(*)=4 AND bool_and(pending AND NOT enable_status_updates) FROM user_contact_methods`)
	campaignExec(t, c, `UPDATE user_contact_methods SET disabled=false,enable_status_updates=(name='Office') WHERE name<>'Hook'`)
}

func checkOwnership(t *testing.T, c *pgx.Conn) {
	t.Helper()
	versions := checkGenerated(t, c, 323, nil)
	before := migratetest.Capture(t, t.Context(), c)
	_, err := c.Exec(t.Context(), `UPDATE users SET alert_status_log_contact_method_id='00000000-0000-4000-8000-000000000013' WHERE name='Alpha'`)
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	require.Equal(t, "23514", pg.Code)
	require.Equal(t, "alert_status_user_id_match", pg.ConstraintName)
	before.RequireEqual(t, migratetest.Capture(t, t.Context(), c))
	// A nested update with only pg_catalog on search_path must resolve the
	// existing status contact and rotate the right membership version.
	campaignExec(t, c, `INSERT INTO user_organization_assignments
 (user_id,effective_organization_id,effective_organization_classification,organization_role,mapping_outcome,matched_count,source_config_version,authoritative_evaluated_at)
 SELECT id,'296e2656-7221-53fe-bd0a-832d24ccfd03','DEFAULT','NONE','ZERO',0,'test',now() FROM users WHERE name='Alpha'`)
	campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(u.name='Alpha' AND cm.name='Office' AND a.organization_role='NONE' AND a.effective_organization_id=o.id)
 FROM user_organization_assignments a JOIN users u ON u.id=a.user_id JOIN user_contact_methods cm ON cm.id=u.alert_status_log_contact_method_id AND cm.user_id=u.id
 JOIN organizations o ON o.classification='DEFAULT'`)
	const member = "member:00000000-0000-4000-8000-000000000001"
	original := versions[member]
	delete(versions, member)
	updated := checkGenerated(t, c, 323, versions)
	require.NotEmpty(t, updated[member])
	require.NotEqual(t, original, updated[member])
	// The assignment also advances personal key authority exactly once.
	expectRows(t, c, "SELECT name,personal_key_authority_version FROM users", "VALUES ('Alpha',2::bigint),('Beta',1)")
}

// These are the complete column sets for the populated graph, starting at
// its seed version. Check names, native types, typmods and nullability even
// when all samples of a nullable field happen to contain SQL NULL.
func checkPeopleColumns(t *testing.T, c *pgx.Conn, pos int) {
	t.Helper()
	users := "id:uuid name:text bio:text role:enum_user_role email:text"
	contacts := "id:uuid user_id:uuid name:text type:enum_user_contact_method_type value:text disabled:bool"
	rules := "id:uuid user_id:uuid contact_method_id:uuid delay_minutes:int4 created_at:timestamptz?"
	if pos >= 49 {
		users += " avatar_url:text"
	}
	if pos >= 91 {
		users += " alert_status_log_contact_method_id:uuid?"
	}
	if pos >= 98 {
		contacts += " last_test_verify_at:timestamptz?"
	}
	if pos >= 196 {
		contacts += " metadata:jsonb?"
	}
	if pos >= 233 {
		contacts += " enable_status_updates:bool"
	}
	if pos >= 234 {
		contacts += " pending:bool"
	}
	if pos >= 250 {
		contacts += " dest:jsonb"
	}
	if pos >= 288 {
		contacts += " private:bool"
	}
	if pos >= 314 {
		users += " personal_key_authority_version:int8"
	}
	if pos >= 316 {
		contacts += " directory_target_version:uuid directory_verified_at:timestamptz? directory_purpose:text? directory_grant_home:uuid? directory_authority_version:int8?"
	}
	if pos >= 321 {
		users += " membership_response_version:uuid"
		contacts += " contact_response_version:uuid"
	}
	for table, fields := range map[string]string{"users": users, "user_contact_methods": contacts, "user_notification_rules": rules} {
		rows, err := c.Query(t.Context(), `SELECT a.attname||':'||t.typname||CASE WHEN a.attnotnull THEN '' ELSE '?' END, a.atttypmod
 FROM pg_attribute a JOIN pg_type t ON t.oid=a.atttypid WHERE a.attrelid=$1::regclass AND a.attnum>0 AND NOT a.attisdropped`, table)
		require.NoError(t, err)
		var got []string
		for rows.Next() {
			var column string
			var modifier int
			require.NoError(t, rows.Scan(&column, &modifier))
			require.Equal(t, -1, modifier, column)
			got = append(got, column)
		}
		require.NoError(t, rows.Err())
		require.ElementsMatch(t, strings.Fields(fields), got, table)
	}
}
