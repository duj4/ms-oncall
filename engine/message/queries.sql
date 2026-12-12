-- name: MessageMgrGetPending :many
SELECT
    msg.id,
    msg.message_type,
    cm.id AS cm_id,
    chan.id AS chan_id,
    coalesce(cm.dest, chan.dest) AS dest,
    msg.alert_id,
    msg.alert_log_id,
    msg.user_verification_code_id,
    cm.user_id,
    msg.service_id,
    msg.created_at,
    msg.sent_at,
    msg.status_alert_ids,
    msg.schedule_id,
    msg.stage_entry_id,
    msg.notification_stage_path_id,
    (cycle.multi_ack IS FALSE)::boolean AS coalesce_stage_paths,
    msg.response_bundle_organization_id,
    svc.organization_id AS service_organization_id,
    (EXISTS (SELECT FROM logical_alert_notifications n WHERE n.id = msg.id)) AS response_frozen,
    coalesce(cycle.multi_ack AND (a.status = 'active' OR es.stage_entry_id IS DISTINCT FROM msg.stage_entry_id), false)::boolean AS keep_single
FROM
    outgoing_messages msg
    LEFT JOIN user_contact_methods cm ON cm.id = msg.contact_method_id
    LEFT JOIN notification_channels chan ON chan.id = msg.channel_id
    LEFT JOIN services svc ON svc.id = msg.service_id AND NOT cm.pending
    LEFT JOIN notification_policy_cycles cycle ON cycle.id = msg.cycle_id
    LEFT JOIN alerts a ON a.id = msg.alert_id
    LEFT JOIN escalation_policy_state es ON es.alert_id = a.id
WHERE
    sent_at >= $1
    OR last_status = 'pending'
    AND (msg.contact_method_id ISNULL
        OR msg.message_type = 'verification_message'
        OR NOT cm.disabled);

