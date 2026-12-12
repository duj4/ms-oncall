package migrate

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const slackSignalMigration = "slack-signal-decommission"

func TestPostgresSlackSignalDecommission(t *testing.T) {
	ctx, database, db := boundedAuditDB(t, 318)
	m := Connector(database.Connect)
	f := newServiceProfileFixture(t, ctx, db)
	cm, verification, slack, webhook := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	pending, delivered, verifyMsg, retained := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	add := func(query string, args ...any) {
		t.Helper()
		enforcementExec(t, ctx, db, query, args...)
	}
	value := func(query string, args ...any) string {
		t.Helper()
		var result string
		require.NoError(t, db.QueryRowContext(ctx, query, args...).Scan(&result))
		return result
	}
	add(`INSERT INTO notification_channels(id,type,name,value) VALUES
		($1,'SLACK','Retired fixture','C_SYNTHETIC'), ($2,'WEBHOOK','Retained fixture','https://example.test/notify')`, slack, webhook)
	add(`INSERT INTO user_contact_methods(id,user_id,name,type,value,pending) VALUES($1,$2,'Slack fixture','SLACK_DM','U_SYNTHETIC',true)`, cm, f.user)
	add(`INSERT INTO user_verification_codes(id,contact_method_id,code,expires_at,sent) VALUES($1,$2,123456,now()+interval '1 hour',true)`, verification, cm)
	add(`INSERT INTO user_slack_data(id,access_token) VALUES($1,'synthetic-only')`, f.user)
	add(`INSERT INTO auth_subjects(provider_id,subject_id,user_id,cm_id) VALUES('slack:T_SYNTHETIC','U_SYNTHETIC',$1,$2)`, f.user, cm)
	add(`INSERT INTO auth_subjects(provider_id,subject_id,user_id) VALUES('synthetic-oidc','human',$1)`, f.user)
	add(`INSERT INTO auth_link_requests(id,provider_id,subject_id,expires_at) VALUES(gen_random_uuid(),'slack:T_SYNTHETIC','U_SYNTHETIC',now()+interval '1 hour')`)
	add(`INSERT INTO auth_link_requests(id,provider_id,subject_id,expires_at) VALUES(gen_random_uuid(),'synthetic-oidc','human',now()+interval '1 hour')`)
	add(`INSERT INTO outgoing_messages(id,message_type,service_id,channel_id) VALUES($1,'signal_message',$2,$3),($4,'test_notification',$2,$3)`, pending, f.service, webhook, retained)
	add(`INSERT INTO outgoing_messages(id,message_type,service_id,channel_id,last_status,sent_at,provider_msg_id)
		VALUES($1,'signal_message',$2,$3,'delivered',now(),'builtin-slack-channel:synthetic')`, delivered, f.service, slack)
	add(`INSERT INTO outgoing_messages(id,message_type,contact_method_id,user_id,user_verification_code_id,last_status,sent_at)
		VALUES($1,'verification_message',$2,$3,$4,'delivered',now())`, verifyMsg, cm, f.user, verification)
	add(`INSERT INTO pending_signals(dest_id,service_id,params,message_id) VALUES
		($1,$2,'{"fixture":"not retained"}',NULL), ($1,$2,'{}',$3), ($4,$2,'{}',$5)`, webhook, f.service, pending, slack, delivered)
	add(`INSERT INTO river_job(kind,args,max_attempts) VALUES('synthetic-shared-control','{}',3)`)
	// The old pending_signals trigger enqueues the scheduling job. Seed the
	// periodic cleanup job separately because the old worker is stopped.
	add(`INSERT INTO river_queue(name,updated_at) VALUES('engine-signal-mgr',now())`)
	add(`INSERT INTO river_job(kind,args,max_attempts,queue) VALUES
		('signal-manager-cleanup','{}',3,'engine-signal-mgr'),
		('synthetic-unrelated','{}',3,'engine-signal-mgr')`)
	alert := serviceProfileAlert(t, ctx, db, f.service, "closed")
	add(`INSERT INTO alert_status_subscriptions(alert_id,last_alert_status,channel_id) VALUES($1,'active',$2),($1,'active',$3)`, alert, slack, webhook)
	event := uuid.New()
	add(`INSERT INTO product_audit_events(event_id,request_id,attempt_id,occurred_at,actor_kind,authority_source,
		authority_role,organization_role,operation,outcome,reason_code,target_id,target_organization_id)
		VALUES($1,gen_random_uuid(),gen_random_uuid(),now(),'unknown','unknown','unknown','unknown',
		'contact_method.verify','validation_failed','invalid_fields',$2,$3)`, event, cm, f.org)

	const priorHistory = `SELECT jsonb_agg(to_jsonb(h) ORDER BY h.id)::text FROM message_status_history h WHERE message_id = $1`
	const fullMessage = `SELECT to_jsonb(m)::text FROM outgoing_messages m WHERE id = $1`
	const auditRow = `SELECT to_jsonb(a)::text FROM product_audit_events a WHERE event_id = $1`
	delivery := value(fullMessage, delivered)
	history := value(priorHistory, delivered)
	verifyHistory := value(priorHistory, verifyMsg)
	shared := value(fullMessage, retained)
	audit := value(auditRow, event)
	assertRolledBack := func() {
		t.Helper()
		require.Equal(t, "318", value(`SELECT count(*) FROM gorp_migrations`))
		require.Equal(t, "pending", value(`SELECT last_status FROM outgoing_messages WHERE id = $1`, pending))
		require.Equal(t, "1", value(`SELECT count(*) FROM user_slack_data WHERE id = $1`, f.user))
		require.Equal(t, "3", value(`SELECT count(*) FROM pending_signals`))
		require.Equal(t, "2", value(`SELECT count(*) FROM river_job WHERE queue='engine-signal-mgr' AND kind LIKE 'signal-manager-%' AND state='available'`))
		require.Equal(t, "true", value(`SELECT to_regclass('signal_decommission_receipt') IS NULL`))
	}
	_, err := m.Up(ctx, slackSignalMigration)
	require.ErrorContains(t, err, "unrelated active work in its retired queue")
	assertRolledBack()
	require.Equal(t, "available", value(`SELECT state FROM river_job WHERE kind='synthetic-unrelated'`))
	add(`DELETE FROM river_job WHERE kind='synthetic-unrelated'`)
	add(`INSERT INTO escalation_policy_actions(escalation_policy_step_id,channel_id) VALUES($1,$2)`, f.step, slack)
	_, err = m.Up(ctx, slackSignalMigration)
	require.ErrorContains(t, err, "disposition of existing notification routing references")
	assertRolledBack()
	add(`DELETE FROM escalation_policy_actions WHERE channel_id=$1`, slack)
	add(`INSERT INTO user_notification_rules(user_id,contact_method_id) VALUES($1,$2)`, f.user, cm)
	_, err = m.Up(ctx, slackSignalMigration)
	require.ErrorContains(t, err, "disposition of existing notification routing references")
	assertRolledBack()
	add(`DELETE FROM user_notification_rules WHERE contact_method_id=$1`, cm)
	schedule := uuid.New()
	add(`INSERT INTO schedules(id,name,time_zone,organization_id) VALUES($1,'Migration schedule','Etc/UTC',$2)`, schedule, f.org)
	add(`INSERT INTO schedule_data(schedule_id,data) VALUES($1,jsonb_build_object('V1',jsonb_build_object(
		'TemporarySchedules',NULL,'OnCallNotificationRules',jsonb_build_array(jsonb_build_object('ID',$1::uuid::text||':0','ChannelID',$2::uuid)))))`, schedule, slack)
	_, err = m.Up(ctx, slackSignalMigration)
	require.ErrorContains(t, err, "disposition of existing notification routing references")
	assertRolledBack()
	add(`DELETE FROM schedule_data WHERE schedule_id=$1`, schedule)

	add(`UPDATE pending_signals SET message_id=$1 WHERE message_id=$2`, retained, pending)
	_, err = m.Up(ctx, slackSignalMigration)
	require.ErrorContains(t, err, "inconsistent outgoing message reference")
	assertRolledBack()
	add(`UPDATE pending_signals SET message_id=$1 WHERE message_id=$2`, pending, retained)

	add(`CREATE FUNCTION fixture_fail_decommission() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'synthetic retirement rollback'; END; $$`)
	add(`CREATE TRIGGER fixture_fail_decommission BEFORE DELETE ON auth_subjects
		FOR EACH ROW WHEN (OLD.provider_id LIKE 'slack:%') EXECUTE FUNCTION fixture_fail_decommission()`)
	_, err = m.Up(ctx, slackSignalMigration)
	require.ErrorContains(t, err, "synthetic retirement rollback")
	assertRolledBack()
	add(`DROP TRIGGER fixture_fail_decommission ON auth_subjects`)
	add(`DROP FUNCTION fixture_fail_decommission()`)

	count, err := m.Up(ctx, slackSignalMigration)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	const newestMigration = `SELECT id FROM gorp_migrations ORDER BY id DESC LIMIT 1`
	require.Equal(t, "20261211090000-slack-signal-decommission.sql", value(newestMigration))
	require.Equal(t, "true", value(`SELECT to_regclass('pending_signals') IS NULL AND to_regclass('user_slack_data') IS NULL`))
	require.Equal(t, "1", value(`SELECT unscheduled_count FROM signal_decommission_receipt`))
	require.Equal(t, "failed", value(`SELECT last_status FROM outgoing_messages WHERE id = $1 AND next_retry_at IS NULL`, pending))
	require.Equal(t, "pending,failed", value(`SELECT string_agg(status::text,',' ORDER BY id) FROM message_status_history WHERE message_id=$1`, pending))
	require.Equal(t, delivery, value(fullMessage, delivered))
	require.Equal(t, history, value(priorHistory, delivered))
	require.Equal(t, verifyHistory, value(priorHistory, verifyMsg))
	require.Equal(t, "-1", value(`SELECT code FROM user_verification_codes WHERE id=$1 AND expires_at<=now()`, verification))
	require.Equal(t, audit, value(auditRow, event))
	require.Equal(t, shared, value(fullMessage, retained))
	require.Equal(t, "0", value(`SELECT count(*) FROM alert_status_subscriptions WHERE channel_id=$1`, slack))
	require.Equal(t, "1", value(`SELECT count(*) FROM alert_status_subscriptions WHERE channel_id=$1`, webhook))
	require.Equal(t, "synthetic-oidc", value(`SELECT provider_id FROM auth_subjects WHERE user_id=$1`, f.user))
	require.Equal(t, "synthetic-oidc", value(`SELECT provider_id FROM auth_link_requests`))
	require.Equal(t, "signal-manager-cleanup,signal-manager-schedule-outgoing-messages", value(`SELECT string_agg(kind,',' ORDER BY kind) FROM river_job
		WHERE queue='engine-signal-mgr' AND state='cancelled' AND finalized_at IS NOT NULL`))
	require.Equal(t, "0", value(`SELECT count(*) FROM river_queue WHERE name='engine-signal-mgr'`))
	require.Equal(t, "available", value(`SELECT state FROM river_job WHERE kind='synthetic-shared-control'`))
	_, err = db.ExecContext(ctx, `INSERT INTO outgoing_messages(channel_id,message_type) VALUES($1,'signal_message')`, webhook)
	require.ErrorContains(t, err, "Signal message type is retired")
	_, err = db.ExecContext(ctx, `INSERT INTO auth_subjects(provider_id,subject_id,user_id) VALUES('slack:T_SYNTHETIC','U_SYNTHETIC',$1)`, f.user)
	require.ErrorContains(t, err, "auth_subjects_no_retired_slack")
	_, err = m.Down(ctx, retiredUIKMigration)
	require.ErrorContains(t, err, "forward-only")
	require.Equal(t, "20261211090000-slack-signal-decommission.sql", value(newestMigration))
	_, err = m.Up(ctx, "")
	require.NoError(t, err)
	require.NoError(t, m.VerifyAll(ctx))
}
