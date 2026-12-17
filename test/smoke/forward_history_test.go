package smoke

import (
	"crypto/sha512"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/migratetest"
)

// Bind the expected multiset to the historical input before advancing.
// Re-evaluating a join against the new schema could hide a replacement
// of both a resource and its dependents.
func historicalRows(t *testing.T, c *pgx.Conn, count int, input, output string) func(*pgx.Conn) {
	t.Helper()
	want := campaignRows(t, c, input)
	require.Len(t, want, count, input)
	return func(after *pgx.Conn) {
		t.Helper()
		require.Equal(t, want, campaignRows(t, after, output), output)
	}
}

func checkLegacyCycles(t *testing.T, c *pgx.Conn, up func(int)) {
	up(54)
	cycles := historicalRows(t, c, 1, "SELECT id,user_id,alert_id::int,started_at FROM user_notification_cycles",
		"SELECT id,user_id,alert_id,started_at FROM notification_policy_cycles")
	up(55)
	cycles(c)
	campaignCheck(t, c, "SELECT checked AND repeat_count=0 FROM notification_policy_cycles")
	state := historicalRows(t, c, 6, `SELECT a.id,s.escalation_policy_id,p.id,a.last_escalation FROM alerts a JOIN services s ON a.service_id=s.id
 JOIN escalation_policy_steps p ON p.escalation_policy_id=s.escalation_policy_id WHERE p.step_number=0 AND a.escalation_level=0`,
		"SELECT alert_id,escalation_policy_id,escalation_policy_step_id,last_escalation FROM escalation_policy_state")
	up(56)
	state(c)
	up(57)
	links := historicalRows(t, c, 2, `SELECT r.id,r.schedule_id,s.time_zone,s.name||' Rotation' FROM rotations r JOIN schedules s ON r.schedule_id=s.id`,
		`SELECT r.id,l.schedule_id,r.time_zone,r.name FROM rotations r JOIN schedule_rules l ON l.tgt_rotation_id=r.id`)
	up(58)
	links(c)
	up(59)
	logs := historicalRows(t, c, 2, "SELECT id,alert_id,contact_method_id,sent_at,true FROM sent_notifications",
		"SELECT id,alert_id,contact_method_id,process_timestamp,completed FROM notification_logs")
	up(60)
	logs(c)
}

func checkLegacyAlerts(t *testing.T, c *pgx.Conn, up func(int)) {
	processed := historicalRows(t, c, 6, "SELECT id,last_action_time FROM alerts CROSS JOIN throttle", "SELECT id,last_processed FROM alerts")
	up(63)
	processed(c)
	up(65)
	created := historicalRows(t, c, 6, "SELECT alert_id,timestamp FROM alert_logs WHERE event='created'", "SELECT id,created_at FROM alerts")
	up(66)
	created(c)
	up(70)
	// Distinct, deterministic descriptions include embedded newlines.
	campaignExec(t, c, `UPDATE alerts SET description=CASE id WHEN 1 THEN 'First'||chr(10)||'Second'||chr(10)||'Third' ELSE 'Single '||id END`)
	up(71)
	for id := 1; id <= 6; id++ {
		description := fmt.Sprintf("Single %d", id)
		if id == 1 {
			description = "First\nSecond\nThird"
		}
		var key string
		require.NoError(t, c.QueryRow(t.Context(), "SELECT dedup_key FROM alerts WHERE id=$1", id).Scan(&key))
		require.Equal(t, fmt.Sprintf("auto:1:%x", sha512.Sum512([]byte(description))), key)
	}
}

func checkLegacyMessages(t *testing.T, c *pgx.Conn, up func(int)) {
	up(85)
	messages := historicalRows(t, c, 2, `SELECT l.id,l.contact_method_id,l.alert_id,l.process_timestamp,n.id,n.user_id,a.service_id,s.escalation_policy_id
 FROM notification_logs l JOIN notification_policy_cycles n USING(alert_id) JOIN alerts a ON a.id=l.alert_id JOIN services s ON s.id=a.service_id`,
		`SELECT id,contact_method_id,alert_id,sent_at,cycle_id,user_id,service_id,escalation_policy_id FROM outgoing_messages`)
	tick := historicalRows(t, c, 1, "SELECT max(process_timestamp) FROM notification_logs", "SELECT last_tick FROM notification_policy_cycles")
	up(86)
	messages(c)
	tick(c)
	campaignCheck(t, c, `SELECT bool_and(last_status='sent' AND message_type='alert_notification' AND sent_at=created_at AND sent_at=last_status_at) FROM outgoing_messages`)
	up(88)
	campaignExec(t, c, "UPDATE alerts SET status='closed' WHERE id=6")
	campaignCheck(t, c, "SELECT dedup_key IS NOT NULL FROM alerts WHERE id=6")
	keys := historicalRows(t, c, 6, "SELECT id,service_id,status,CASE WHEN id<>6 THEN dedup_key END FROM alerts",
		"SELECT id,service_id,status,dedup_key FROM alerts")
	up(89)
	keys(c)
	up(91)
	const rules = "SELECT id,user_id,contact_method_id,delay_minutes FROM user_notification_rules"
	valid := historicalRows(t, c, 2, rules, rules)
	campaignExec(t, c, `INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes)
 SELECT gen_random_uuid(),u.id,m.id,4 FROM users u CROSS JOIN user_contact_methods m WHERE m.type='VOICE' AND u.id<>m.user_id`)
	campaignCheck(t, c, "SELECT count(*)=3 FROM user_notification_rules")
	up(92)
	valid(c)
	up(98)
	const steps = "SELECT id,escalation_policy_id,step_number FROM escalation_policy_steps"
	const participants = "SELECT id,rotation_id,user_id,position FROM rotation_participants"
	stepOrder := historicalRows(t, c, 4, steps, steps)
	partOrder := historicalRows(t, c, 2, participants, participants)
	campaignExec(t, c, `UPDATE escalation_policy_steps SET step_number=8 WHERE step_number=2;
 UPDATE rotation_participants SET position=9 WHERE position=1`)
	campaignCheck(t, c, `SELECT (SELECT max(step_number)=8 FROM escalation_policy_steps) AND (SELECT max(position)=9 FROM rotation_participants)`)
	up(99)
	stepOrder(c)
	up(100)
	partOrder(c)
	keys(c)
	up(101)
	keys(c)
	expectRows(t, c, "SELECT id,summary,details FROM alerts", `VALUES (1::bigint,'First','Second'||chr(10)||'Third'),
 (2,'Single 2',''),(3,'Single 3',''),(4,'Single 4',''),(5,'Single 5',''),(6,'Single 6','')`)
	up(105)
	campaignCheck(t, c, `SELECT count(*)=2 AND bool_and(participant_count=(SELECT count(*) FROM rotation_participants WHERE rotation_id=r.id)) FROM rotations r`)
	up(107)
	campaignCheck(t, c, `SELECT count(*)=2 AND bool_and(step_count=(SELECT count(*) FROM escalation_policy_steps WHERE escalation_policy_id=e.id)) FROM escalation_policies e`)
	linked := historicalRows(t, c, 6, "SELECT id,service_id FROM alerts", "SELECT alert_id,service_id FROM escalation_policy_state")
	up(108)
	linked(c)
}

func checkLegacySubjects(t *testing.T, c *pgx.Conn, up func(int)) func(*pgx.Conn) {
	up(114)
	campaignExec(t, c, `INSERT INTO auth_basic_users(user_id,username,password_hash) SELECT id,'42','unused' FROM users ORDER BY id LIMIT 1;
 INSERT INTO auth_github_users(user_id,github_id) SELECT id,'42' FROM users ORDER BY id DESC LIMIT 1`)
	subjects := historicalRows(t, c, 2, `SELECT CASE row_number() OVER(ORDER BY id) WHEN 1 THEN 'basic' ELSE 'github' END,'42'::text,id FROM users`,
		"SELECT provider_id,subject_id,user_id FROM auth_subjects")
	up(115)
	subjects(c)
	up(123)
	campaignExec(t, c, `INSERT INTO alerts(service_id,summary,dedup_key) SELECT service_id,'Unassigned','other:unassigned' FROM alerts WHERE id=1`)
	campaignCheck(t, c, `SELECT NOT EXISTS(SELECT FROM escalation_policy_state s JOIN alerts a ON s.alert_id=a.id WHERE a.summary='Unassigned')`)
	backfill := historicalRows(t, c, 1, `SELECT a.id,a.service_id,s.escalation_policy_id FROM alerts a JOIN services s ON s.id=a.service_id WHERE a.summary='Unassigned'`,
		`SELECT alert_id,service_id,escalation_policy_id FROM escalation_policy_state WHERE last_escalation IS NULL`)
	up(124)
	backfill(c)
	return subjects
}

func checkLegacyDelivery(t *testing.T, c *pgx.Conn, up func(int)) {
	up(161)
	campaignExec(t, c, `UPDATE schedule_rules SET start_time='08:15:35',end_time='16:20:59' WHERE id=(SELECT id FROM schedule_rules ORDER BY id LIMIT 1)`)
	windows := historicalRows(t, c, 2, `SELECT id,schedule_id,tgt_rotation_id,CASE WHEN start_time='00:00' THEN time '00:00' ELSE time '08:15' END,
 CASE WHEN start_time='00:00' THEN time '00:00' ELSE time '16:20' END FROM schedule_rules`,
		"SELECT id,schedule_id,tgt_rotation_id,start_time,end_time FROM schedule_rules")
	up(162)
	windows(c)
	up(165)
	campaignExec(t, c, `INSERT INTO twilio_sms_callbacks(phone_number,callback_id,code,twilio_sid)
 SELECT '12025550101',gen_random_uuid(),code,ref FROM (VALUES(1,'a'),(1,'b'),(999,'c')) x(code,ref)`)
	callback := historicalRows(t, c, 1, "SELECT id,callback_id,1::bigint FROM twilio_sms_callbacks WHERE code=1 ORDER BY id DESC LIMIT 1",
		"SELECT id,callback_id,alert_id FROM twilio_sms_callbacks")
	up(166)
	callback(c)
	up(175)
	campaignExec(t, c, `INSERT INTO notification_channels(id,type,name,value,meta) VALUES
 (gen_random_uuid(),'SLACK','Imported','https://example.invalid/old','{"chanID":"C1","extra":7}')`)
	const channel = "SELECT id,value,meta FROM notification_channels WHERE name='Imported'"
	imported := historicalRows(t, c, 1, `SELECT id,'C1'::text,'{"chanID":"C1","extra":7,"webhookURL":"https://example.invalid/old"}'::jsonb FROM notification_channels`, channel)
	up(176)
	imported(c)
	up(177)
	campaignExec(t, c, `INSERT INTO notification_channels(id,type,name,value) VALUES(gen_random_uuid(),'SLACK','Blank','C2')`)
	campaignCheck(t, c, "SELECT meta IS NULL FROM notification_channels WHERE name='Blank'")
	up(178)
	imported(c)
	campaignCheck(t, c, "SELECT meta='{}'::jsonb FROM notification_channels WHERE name='Blank'")
	up(183)
	campaignExec(t, c, `INSERT INTO user_verification_codes(id,user_id,contact_method_value,code,expires_at,send_to)
 SELECT gen_random_uuid(),user_id,value,123456,now()+interval '1 hour',id FROM user_contact_methods WHERE type='VOICE';
 INSERT INTO user_verification_codes(id,user_id,contact_method_value,code,expires_at)
 SELECT gen_random_uuid(),id,'unlinked',234567,now()+interval '1 hour' FROM users`)
	campaignCheck(t, c, "SELECT count(*)=3 FROM user_verification_codes")
	codes := historicalRows(t, c, 1, `SELECT id,code,expires_at,send_to,false FROM user_verification_codes WHERE code=123456`,
		"SELECT id,code,expires_at,contact_method_id,sent FROM user_verification_codes")
	up(184)
	codes(c)
}

func checkLegacySessions(t *testing.T, c *pgx.Conn, up func(int), migrationID string) {
	up(199)
	campaignExec(t, c, `INSERT INTO auth_user_sessions(id,user_id,user_agent,created_at,last_access_at)
 SELECT gen_random_uuid(),id,'fixture','2020-01-01Z',CASE WHEN row_number() OVER (ORDER BY id)=1 THEN '2021-01-01Z'::timestamptz END FROM users`)
	campaignCheck(t, c, "SELECT count(*)=2 AND count(last_access_at)=1 FROM auth_user_sessions")
	const identity = "SELECT id,user_id,created_at,user_agent FROM auth_user_sessions"
	same := historicalRows(t, c, 2, identity, identity)
	retained := historicalRows(t, c, 1, "SELECT id,last_access_at FROM auth_user_sessions WHERE last_access_at IS NOT NULL",
		"SELECT id,last_access_at FROM auth_user_sessions WHERE last_access_at='2021-01-01Z'")
	filled := historicalRows(t, c, 1, "SELECT id FROM auth_user_sessions WHERE last_access_at IS NULL",
		fmt.Sprintf("SELECT id FROM auth_user_sessions WHERE last_access_at=(SELECT applied_at FROM gorp_migrations WHERE id='%s')", migrationID))
	up(200)
	same(c)
	retained(c)
	filled(c)
	up(210)
	campaignExec(t, c, `UPDATE users SET alert_status_log_contact_method_id=m.id FROM user_contact_methods m WHERE m.user_id=users.id AND m.type='VOICE';
 INSERT INTO alert_logs(alert_id,event,message) VALUES(6,'closed','Closed');
 INSERT INTO user_last_alert_log(user_id,alert_id,log_id,next_log_id)
 SELECT u.id,l.alert_id,l.id,l.id FROM users u CROSS JOIN alert_logs l WHERE u.alert_status_log_contact_method_id IS NOT NULL
 AND ((l.alert_id=1 AND l.event='created') OR (l.alert_id=6 AND l.event='closed' AND l.id=(SELECT max(id) FROM alert_logs)))`)
	campaignCheck(t, c, "SELECT count(*)=2 FROM user_last_alert_log")
	subscribed := historicalRows(t, c, 1, "SELECT id,1::bigint,'triggered'::text,NULL::uuid FROM user_contact_methods WHERE type='VOICE'",
		"SELECT contact_method_id,alert_id,last_alert_status::text,channel_id FROM alert_status_subscriptions")
	up(211)
	subscribed(c)
	up(220)
	campaignExec(t, c, "INSERT INTO alert_metrics(alert_id,service_id) SELECT id,service_id FROM alerts WHERE id=6")
	campaignCheck(t, c, "SELECT count(*)=1 FROM alert_metrics")
	up(221)
	campaignCheck(t, c, "SELECT NOT EXISTS(TABLE alert_metrics) AND EXISTS(SELECT FROM alerts WHERE id=6 AND status='closed')")
}

func checkLegacyChannels(t *testing.T, c *pgx.Conn, up func(int)) {
	const channels = "SELECT id,name,value,meta,dest FROM notification_channels"
	destination := func(key string) func(*pgx.Conn) {
		return historicalRows(t, c, 4, fmt.Sprintf(`SELECT id,name,value,meta,jsonb_build_object('Type','builtin-slack-channel','Args',jsonb_build_object('%s',value))
 FROM notification_channels WHERE type='SLACK'`, key), channels)
	}
	initial, converted := destination("slack-channel-id"), destination("slack_channel_id")
	up(251)
	initial(c)
	up(256)
	converted(c)
	up(261)
	campaignExec(t, c, `INSERT INTO river_job(kind,max_attempts,args,metadata,tags) VALUES
 ('empty',2,NULL,'{}',NULL),('retained',3,'{"value":1}','{"key":null}',ARRAY['b','a'])`)
	tags := historicalRows(t, c, 2, `SELECT id,kind,CASE WHEN kind='empty' THEN ARRAY[]::text[] ELSE ARRAY['b','a'] END FROM river_job`,
		"SELECT id,kind,tags::text[] FROM river_job")
	fields := historicalRows(t, c, 2, `SELECT id,kind,CASE WHEN kind='empty' THEN '{}'::jsonb ELSE '{"value":1}' END,
 CASE WHEN kind='empty' THEN '{}'::jsonb ELSE '{"key":null}' END FROM river_job`, "SELECT id,kind,args,metadata FROM river_job")
	up(262)
	tags(c)
	up(263)
	fields(c)
	up(269)
	updates := historicalRows(t, c, 2, "SELECT id FROM rotations", "SELECT entity_id FROM entity_updates WHERE entity_type='rotation'")
	up(270)
	updates(c)
	up(280)
	tags(c)
	fields(c)
	converted(c)
}

// Exercise the historical insert triggers without starting any workers.
// Preserve all pending rows for the decommission migration.
func signalJobs(t *testing.T, p *forwardPath, c *pgx.Conn) *pgx.Conn {
	campaignExec(t, c, `INSERT INTO notification_channels(id,name,type,value) VALUES(gen_random_uuid(),'Hook','WEBHOOK','https://example.invalid/hook');
 INSERT INTO escalation_policy_steps(escalation_policy_id) SELECT id FROM escalation_policies;
 INSERT INTO users(id,name) VALUES(gen_random_uuid(),'Participant');
 INSERT INTO notification_policy_cycles(user_id,alert_id) SELECT u.id,a.id FROM users u CROSS JOIN alerts a`)
	step := historicalRows(t, c, 1, "SELECT id,escalation_policy_id,false FROM escalation_policy_steps", "SELECT id,escalation_policy_id,multi_ack FROM escalation_policy_steps")
	cycle := historicalRows(t, c, 1, "SELECT id,user_id,alert_id,started_at,false FROM notification_policy_cycles", "SELECT id,user_id,alert_id,started_at,multi_ack FROM notification_policy_cycles")
	const add = `INSERT INTO pending_signals(dest_id,service_id,params)
 SELECT n.id,s.id,'{}' FROM notification_channels n CROSS JOIN services s`
	const jobs = ` FROM river_job WHERE kind='signal-manager-schedule-outgoing-messages'`
	c = p.advance(t, 284)
	campaignExec(t, c, add)
	campaignCheck(t, c, "SELECT count(*)=1 AND min(queue)='default'"+jobs)
	c = p.advance(t, 285)
	campaignExec(t, c, add)
	campaignCheck(t, c, "SELECT count(*)=2 AND count(*) FILTER(WHERE queue='engine-signal-mgr')=1"+jobs)
	c = p.advance(t, 287)
	step(c)
	cycle(c)
	c = p.advance(t, 289)
	// Two inserts in one transaction must coalesce. A later transaction on
	// this very connection must be able to enqueue for the same service.
	campaignExec(t, c, add+";"+add)
	campaignCheck(t, c, "SELECT count(*)=3"+jobs)
	campaignExec(t, c, add)
	campaignCheck(t, c, `SELECT count(*)=4 AND count(*) FILTER(WHERE queue='engine-signal-mgr')=3 AND
 bool_and(args='{"ServiceID":"00000000-0000-4000-8000-000000000033"}'::jsonb AND priority=2 AND max_attempts=25 AND state='available')`+jobs)
	campaignCheck(t, c, "SELECT count(*)=5 FROM pending_signals")
	retired := historicalRows(t, c, 4, "SELECT id,queue,args"+jobs, "SELECT id,queue,args"+jobs+" AND state='cancelled' AND finalized_at IS NOT NULL")
	c = p.advance(t, 319)
	retired(c)
	campaignCheck(t, c, "SELECT unscheduled_count=5 AND to_regclass('pending_signals') IS NULL FROM signal_decommission_receipt")
	c = p.finish(t)
	step(c)
	cycle(c)
	retired(c)
	return c
}

// Start with real service data but no legacy incidents. Only create the
// alert once the native creation trigger has been installed.
func legacyResources(t *testing.T, p *forwardPath) {
	c := p.observe(t)
	campaignExec(t, c, `INSERT INTO users(id,name,email,role) VALUES('00000000-0000-4000-8000-000000000001','Example','','user');
 INSERT INTO escalation_policy(id,name) VALUES('00000000-0000-4000-8000-000000000051','Primary');
 INSERT INTO escalation_policy_step(id,delay,step_number,escalation_policy_id)
 SELECT '00000000-0000-4000-8000-000000000052',3,1,id FROM escalation_policy;
 INSERT INTO service(id,name,escalation_policy_id)
 SELECT '00000000-0000-4000-8000-000000000053','Example',id FROM escalation_policy`)
	campaignCheck(t, c, "SELECT NOT EXISTS(TABLE incident) AND to_regclass('alerts') IS NULL")
	const service = `SELECT s.id,s.name,e.id,e.name,p.id,p.delay,p.step_number FROM service s JOIN escalation_policy e ON e.id=s.escalation_policy_id JOIN escalation_policy_step p ON p.escalation_policy_id=e.id`
	unchanged := historicalRows(t, c, 1, service, service)
	c = p.advance(t, 7)
	unchanged(c)
	campaignCheck(t, c, "SELECT NOT EXISTS(TABLE alerts) AND NOT EXISTS(TABLE alert_logs) AND NOT EXISTS(TABLE incident)")
	start := campaignClock(t, c)
	campaignExec(t, c, `INSERT INTO alerts(description,service_id) SELECT 'Native',id FROM service`)
	end := campaignClock(t, c)
	var createdAt time.Time
	require.NoError(t, c.QueryRow(t.Context(), `SELECT l.timestamp::timestamptz FROM alert_logs l JOIN alerts a ON a.id=l.alert_id
 WHERE l.event='created' AND l.message='Created via: manual' AND a.source='manual' AND a.status='triggered'
 AND a.description='Native' AND a.service_id='00000000-0000-4000-8000-000000000053'`).Scan(&createdAt))
	require.True(t, !createdAt.Before(start) && !createdAt.After(end))
	const log = `SELECT id,alert_id,event::text,message,timestamp::timestamptz FROM alert_logs WHERE event='created'`
	originalLog := historicalRows(t, c, 1, log, log)
	const alert = `SELECT id,service_id::uuid,description,source::text,status::text FROM alerts`
	originalAlert := historicalRows(t, c, 1, alert, alert)
	created := historicalRows(t, c, 1, `SELECT alert_id,timestamp::timestamptz FROM alert_logs WHERE event='created'`, "SELECT id,created_at FROM alerts")
	campaignExec(t, c, `INSERT INTO schedule(id,name,description,time_zone) VALUES('00000000-0000-4000-8000-000000000054','Central','Example',-6);
 INSERT INTO schedule_layer(id,schedule_id,effective_date,name,rotation_type,shift_length,description)
 SELECT '00000000-0000-4000-8000-000000000055',id,'2020-01-01','Daily','daily',1,'Example' FROM schedule;
 INSERT INTO schedule_layer_user(id,schedule_layer_id,step_number,user_id) SELECT 'member',l.id,1,u.id FROM schedule_layer l CROSS JOIN users u;
 INSERT INTO escalation_policy_action(id,escalation_policy_step_id,type_id,type_text)
 SELECT '00000000-0000-4000-8000-000000000056',p.id,s.id,'schedule_reference' FROM escalation_policy_step p CROSS JOIN schedule s;
 INSERT INTO integration(id,service_id,type,name) SELECT 'fixture',id,'API','Grafana' FROM service`)
	action := historicalRows(t, c, 1, "SELECT id::uuid,escalation_policy_step_id::uuid,type_id::uuid FROM escalation_policy_action",
		"SELECT id,escalation_policy_step_id::uuid,schedule_id::uuid FROM escalation_policy_actions")
	graph := historicalRows(t, c, 1, `SELECT s.id::uuid,s.name,'America/Chicago'::text,l.id::uuid,l.effective_date::timestamptz,u.user_id,0
 FROM schedule s JOIN schedule_layer l ON l.schedule_id=s.id JOIN schedule_layer_user u ON u.schedule_layer_id=l.id`,
		`SELECT s.id,s.name,s.time_zone,r.id,r.start_time,m.user_id,m.position FROM schedules s JOIN rotations r ON r.schedule_id=s.id JOIN rotation_participants m ON m.rotation_id=r.id`)
	action(p.advance(t, 8))
	c = p.advance(t, 11)
	graph(c)
	action(c)
	c = p.advance(t, 25)
	const key = "SELECT id,name,type::text,service_id::uuid FROM integration_keys"
	campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(name='Grafana' AND type='grafana' AND service_id='00000000-0000-4000-8000-000000000053' AND id IS NOT NULL) FROM integration_keys`)
	retained := historicalRows(t, c, 1, key, key)
	c = p.advance(t, 26)
	campaignCheck(t, c, "SELECT step_number=0 FROM escalation_policy_step")
	c = p.advance(t, 29)
	campaignExec(t, c, `INSERT INTO user_contact_methods(id,user_id,name,type,value) SELECT gen_random_uuid(),id,'SMS','SMS','+12025550101' FROM users;
 INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes) SELECT gen_random_uuid(),user_id,id,3 FROM user_contact_methods;
 INSERT INTO sent_notifications(id,alert_id,contact_method_id,sent_at) SELECT gen_random_uuid(),a.id,m.id,l.timestamp+interval '3 minutes' FROM alerts a JOIN alert_logs l ON l.alert_id=a.id AND l.event='created' CROSS JOIN user_contact_methods m`)
	delivery := historicalRows(t, c, 1, `SELECT s.id,s.alert_id,s.contact_method_id,s.sent_at,r.id,r.user_id,l.timestamp FROM sent_notifications s JOIN user_notification_rules r USING(contact_method_id) JOIN alert_logs l ON l.alert_id=s.alert_id AND l.event='created'`,
		`SELECT s.id,s.alert_id,s.contact_method_id,s.sent_at,s.notification_rule_id,n.user_id,n.started_at FROM sent_notifications s JOIN user_notification_cycles n ON n.id=s.cycle_id AND n.alert_id=s.alert_id`)
	c = p.advance(t, 30)
	delivery(c)
	c = p.advance(t, 31)
	campaignCheck(t, c, `SELECT e.description='' AND e.repeat=0 AND s.description='' AND s.name='Example' FROM escalation_policy e JOIN service s ON s.escalation_policy_id=e.id`)
	objects := historicalRows(t, c, 1, `SELECT s.id::uuid,s.name,e.id::uuid,e.name,p.id::uuid,p.delay,p.step_number FROM service s JOIN escalation_policy e ON s.escalation_policy_id=e.id JOIN escalation_policy_step p ON p.escalation_policy_id=e.id`,
		`SELECT s.id,s.name,e.id,e.name,p.id,p.delay,p.step_number FROM services s JOIN escalation_policies e ON s.escalation_policy_id=e.id JOIN escalation_policy_steps p ON p.escalation_policy_id=e.id`)
	c = p.advance(t, 36)
	objects(c)
	action(c)
	retained(c)
	snapshot := historicalRows(t, c, 1, "SELECT a.id,s.id,0,1,interval '3 minutes',0 FROM alerts a CROSS JOIN schedules s",
		"SELECT alert_id,schedule_id,step_number,step_max,step_delay,repeat FROM alert_escalation_policy_snapshots")
	c = p.advance(t, 48)
	snapshot(c)
	c = p.advance(t, 65)
	originalAlert(c)
	originalLog(c)
	campaignCheck(t, c, `SELECT NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='alerts'::regclass AND attname='created_at' AND NOT attisdropped)`)
	// Do not let a backfill from the mutable escalation time pass by coincidence.
	campaignExec(t, c, "UPDATE alerts SET last_escalation=clock_timestamp()")
	campaignCheck(t, c, `SELECT a.last_escalation>l.timestamp FROM alerts a JOIN alert_logs l ON l.alert_id=a.id WHERE l.event='created'`)
	const escalation = "SELECT id,last_escalation FROM alerts"
	retainedEscalation := historicalRows(t, c, 1, escalation, escalation)
	c = p.advance(t, 66)
	originalAlert(c)
	originalLog(c)
	retainedEscalation(c)
	created(c)
	campaignCheck(t, c, `SELECT a.attnotnull AND a.atttypid='timestamptz'::regtype AND pg_get_expr(d.adbin,d.adrelid)='now()'
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid='alerts'::regclass AND a.attname='created_at' AND NOT a.attisdropped`)
	campaignCheck(t, c, `SELECT EXISTS(SELECT FROM pg_constraint WHERE conrelid='alerts'::regclass AND contype='f' AND convalidated
 AND pg_get_constraintdef(oid)='FOREIGN KEY (service_id) REFERENCES services(id) ON DELETE CASCADE')`)
	t.Log("native alert created at 7, original log and exact time verified at 66")
	c = p.advance(t, 280)
	created(c)
	objects(c)
	retained(c)
	action(c)
	campaignCheck(t, c, "SELECT count(*)=1 AND bool_and(summary='Native' AND created_at IS NOT NULL) FROM alerts")
	before := migratetest.Capture(t, t.Context(), c)
	n, err := p.m.Up(t.Context(), p.catalog[280].name)
	require.Zero(t, n)
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	require.Equal(t, "23502", pg.Code)
	before.RequireEqual(t, migratetest.Capture(t, t.Context(), p.observe(t)))
	t.Attr("pgtest.checked", "native=7 actions=8 schedule=11 key=25 cycles=30 ids=36 snapshots=48 created=66 rejected=281")
}
