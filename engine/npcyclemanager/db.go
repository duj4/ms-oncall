package npcyclemanager

import (
	"context"
	"database/sql"

	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/engine/processinglock"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/util"
)

// DB manages user notification cycles in Postgres.
//
// It handles queueing of notifications.
type DB struct {
	lock *processinglock.Lock

	queueMessages *sql.Stmt
	log           *alertlog.Store
}

// Name returns the name of the module.
func (db *DB) Name() string { return "Engine.NotificationCycleManager" }

// NewDB creates a new DB.
func NewDB(ctx context.Context, db *sql.DB, log *alertlog.Store) (*DB, error) {
	lock, err := processinglock.NewLock(ctx, db, processinglock.Config{
		Type:    processinglock.TypeNPCycle,
		Version: 2,
	})
	if err != nil {
		return nil, err
	}
	p := &util.Prepare{DB: db, Ctx: ctx}

	return &DB{
		log:  log,
		lock: lock,

		// Invalid recipients remain recorded: advancing the processed tick suppresses
		// only their due intents. Never delete them for affiliation changes, since
		// the existing FK would cascade into pending outbox. ACK/Close retain their
		// existing cleanup, and every queued message still uses the final guard.
		//
		// add messages for notification rules who's delay is between the last tick and now.
		//
		// Example:
		// - policy started at 1:00
		// - notifications were sent for 0-minute at 1:00:15 (last tick = 1:00:15)
		// - at 1:01:15 only notification rules with delays between 15 and 75 seconds would be processed/sent
		// Note: since delays are in minutes, the above example would just send the 1 minute rules (60 seconds)
		queueMessages: p.P(`
			with lock_cycles as (
				select
					cycle.id,
					cycle.alert_id,
					cycle.user_id,
					cycle.started_at,
					cycle.last_tick,
					cycle.stage_entry_id,
					cycle.membership_response_version,
					coalesce(affiliation.id notnull and ep.organization_id = svc.organization_id
						AND (cycle.membership_response_version IS NULL
						     OR cycle.membership_response_version = u.membership_response_version), false) recipient_valid
				from notification_policy_cycles cycle
				left join users u on u.id = cycle.user_id
				left join alerts a on a.id = cycle.alert_id
				left join services svc on svc.id = a.service_id
				left join escalation_policies ep on ep.id = svc.escalation_policy_id
				left join (` + organization.CurrentUserOrganizationsQuery + `) affiliation on
					affiliation.id = cycle.user_id and affiliation.effective_organization_id = svc.organization_id
				where
					last_tick isnull or
					last_tick < now() - '1 minute'::interval
				order by
					last_tick nulls first,
					started_at
				for update of cycle skip locked
				limit 1250
			), deleted as (
				delete from notification_policy_cycles cycle
				using alerts a, lock_cycles lock
				where
					a.id = cycle.alert_id and
					cycle.id = lock.id and
					a.status != 'triggered' and
					(
						-- closing always cancels pending notifications
						a.status = 'closed'

						-- not a multi-ack cycle, so acking cancels it as usual
						or not cycle.multi_ack

						-- ...or this cycle's own user has already acknowledged since
						-- it started; no need to keep paging them.
						or exists (
							select 1
							from alert_logs alog
							where
								alog.alert_id = cycle.alert_id and
								alog.event = 'acknowledged' and
								alog.sub_user_id = cycle.user_id and
								alog.timestamp > cycle.started_at
						)
					)
				returning cycle.id
			), process_cycles as (
				select *
				from lock_cycles lock
				where not exists (
					select null
					from deleted del
					where lock.id = del.id
				)
			), routes as (
				select cycle.id cycle_id, cycle.alert_id, cycle.user_id, cycle.stage_entry_id,
				       cycle.membership_response_version, cm.id contact_method_id,
				       cm.contact_response_version, null::uuid as path_id
				from process_cycles cycle
				join user_notification_rules rule on rule.user_id = cycle.user_id
				join user_contact_methods cm on cm.id = rule.contact_method_id and cm.user_id = rule.user_id
				where cycle.recipient_valid and cycle.stage_entry_id is null
				  and (cycle.last_tick is null or make_interval(mins => rule.delay_minutes) > (cycle.last_tick - cycle.started_at))
				  and make_interval(mins => rule.delay_minutes) <= (now() - cycle.started_at)
				union all
				select cycle.id, cycle.alert_id, cycle.user_id, cycle.stage_entry_id,
				       cycle.membership_response_version, cm.id, cm.contact_response_version, path.id
				from process_cycles cycle
				join notification_stage_paths path on path.cycle_id = cycle.id and path.queued_at is null
				join user_notification_rules rule on rule.id = path.rule_id and rule.user_id = cycle.user_id
					and rule.contact_method_id = path.contact_method_id and rule.delay_minutes = path.delay_minutes
				join user_contact_methods cm on cm.id = rule.contact_method_id and cm.user_id = rule.user_id
					and cm.contact_response_version = path.contact_response_version and not cm.disabled
					and (not cm.pending or cm.dest->>'Type' not in ('builtin-twilio-sms', 'builtin-twilio-voice'))
				where cycle.recipient_valid and path.due_at <= now()
			), inserted as (
				insert into outgoing_messages (
					message_type, contact_method_id, alert_id, cycle_id, user_id,
					service_id, escalation_policy_id, stage_entry_id, membership_response_version, contact_response_version,
					notification_stage_path_id
				)
				select distinct
					cast('alert_notification' as enum_outgoing_messages_type),
					route.contact_method_id, route.alert_id, route.cycle_id, route.user_id,
					a.service_id, svc.escalation_policy_id, route.stage_entry_id,
					route.membership_response_version, route.contact_response_version, route.path_id
				from routes route
				join alerts a on a.id = route.alert_id
				join services svc on svc.id = a.service_id
				returning cycle_id, notification_stage_path_id
			), _mark_paths as (
				update notification_stage_paths p set queued_at = now()
				from inserted msg where msg.notification_stage_path_id = p.id
			), no_first_notif_sent as (
				select user_id, alert_id
				from process_cycles
				where recipient_valid and last_tick isnull and id not in (select cycle_id from inserted)
			), update as (
				update notification_policy_cycles
				set last_tick = greatest(last_tick, now())
				where id in (select id from process_cycles)
			)
			select user_id, alert_id, false recipient_denied from no_first_notif_sent
			union all
			select user_id, alert_id, true from process_cycles where not recipient_valid
		`),
	}, p.Err
}
