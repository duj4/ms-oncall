-- name: AlertLog_InsertEP :exec
-- Inserts a new alert log for all alerts in the escalation policy that are not closed.
WITH locked_subject_key AS MATERIALIZED (
    SELECT k.audit_resource_id FROM integration_keys k WHERE k.id = sqlc.narg(sub_integration_key_id)::uuid FOR KEY SHARE
)
INSERT INTO alert_logs(alert_id, event, sub_type, sub_user_id, sub_integration_key_audit_id, sub_hb_monitor_id, sub_channel_id, sub_classifier, meta, message)
SELECT
    a.id,
    sqlc.arg(event)::enum_alert_log_event,
    sqlc.narg(sub_type)::enum_alert_log_subject_type,
    sqlc.narg(sub_user_id)::uuid,
    (SELECT audit_resource_id FROM locked_subject_key),
    sqlc.narg(sub_hb_monitor_id)::uuid,
    sqlc.narg(sub_channel_id)::uuid,
    sqlc.arg(sub_classifier)::text,
    sqlc.narg(meta)::json,
    sqlc.arg(message)::text
FROM
    alerts a
    JOIN services svc ON svc.id = a.service_id
        AND svc.escalation_policy_id = sqlc.arg(escalation_policy_id)::uuid
WHERE
    a.status != 'closed'
    AND (SELECT count(*) FROM locked_subject_key) >= 0
ORDER BY a.id
FOR KEY SHARE OF a;

-- name: AlertLog_HasRecentDuplicate :one
-- Checks if there is a recent duplicate-suppressed log for the alert.
SELECT
    EXISTS (
        SELECT
            1
        FROM
            alert_logs
        WHERE
            alert_id = @alert_id::bigint
            AND event = 'duplicate_suppressed'
            AND timestamp >(now() - INTERVAL '5 seconds'));

-- name: AlertLog_InsertSvc :exec
-- Inserts a new alert log for all alerts in the service that are not closed.
WITH locked_subject_key AS MATERIALIZED (
    SELECT k.audit_resource_id FROM integration_keys k WHERE k.id = sqlc.narg(sub_integration_key_id)::uuid FOR KEY SHARE
)
INSERT INTO alert_logs(alert_id, event, sub_type, sub_user_id, sub_integration_key_audit_id, sub_hb_monitor_id, sub_channel_id, sub_classifier, meta, message, product_audit, audit_target_organization_id)
SELECT
    a.id,
    sqlc.arg(event)::enum_alert_log_event,
    sqlc.narg(sub_type)::enum_alert_log_subject_type,
    sqlc.narg(sub_user_id)::uuid,
    (SELECT audit_resource_id FROM locked_subject_key),
    sqlc.narg(sub_hb_monitor_id)::uuid,
    sqlc.narg(sub_channel_id)::uuid,
    sqlc.arg(sub_classifier)::text,
    sqlc.narg(meta)::json,
    sqlc.arg(message)::text,
    sqlc.narg(product_audit)::jsonb,
    CASE WHEN sqlc.narg(product_audit)::jsonb IS NOT NULL THEN svc.organization_id END
FROM
    alerts a JOIN services svc ON svc.id = a.service_id
WHERE
    a.service_id = sqlc.narg(service_id)::uuid
    AND ((sqlc.arg(event)::enum_alert_log_event = 'closed'::enum_alert_log_event
            AND a.status != 'closed')
        OR (sqlc.arg(event)::enum_alert_log_event IN ('acknowledged', 'notification_sent')
            AND a.status = 'triggered'))
    AND (SELECT count(*) FROM locked_subject_key) >= 0
ORDER BY a.id
FOR KEY SHARE OF a;

-- name: AlertLog_InsertMany :exec
-- Inserts many alert logs. Non-FK Alert and subject-Key edges cooperate with
-- native deletion in the same SQL statement, including the nil-Tx path.
-- Missing historical IDs retain the original logging behavior.
WITH locked_subject_key AS MATERIALIZED (
    SELECT k.audit_resource_id FROM integration_keys k WHERE k.id = sqlc.narg(sub_integration_key_id)::uuid FOR KEY SHARE
), locked_alerts AS MATERIALIZED (
    SELECT id FROM alerts WHERE id = ANY(sqlc.arg(alert_ids)::bigint[]) ORDER BY id FOR KEY SHARE
)
INSERT INTO alert_logs(alert_id, event, sub_type, sub_user_id, sub_integration_key_audit_id, sub_hb_monitor_id, sub_channel_id, sub_classifier, meta, message, product_audit, audit_target_organization_id)
SELECT
    requested.alert_id,
    sqlc.arg(event)::enum_alert_log_event,
    sqlc.narg(sub_type)::enum_alert_log_subject_type,
    sqlc.narg(sub_user_id)::uuid,
    (SELECT audit_resource_id FROM locked_subject_key),
    sqlc.narg(sub_hb_monitor_id)::uuid,
    sqlc.narg(sub_channel_id)::uuid,
    sqlc.arg(sub_classifier)::text,
    sqlc.narg(meta)::json,
    sqlc.arg(message)::text,
    sqlc.narg(product_audit)::jsonb,
    CASE WHEN sqlc.narg(product_audit)::jsonb IS NOT NULL THEN svc.organization_id END
FROM
    unnest(sqlc.arg(alert_ids)::bigint[]) AS requested(alert_id)
    LEFT JOIN alerts a ON a.id = requested.alert_id
    LEFT JOIN services svc ON svc.id = a.service_id
WHERE (SELECT count(*) FROM locked_subject_key) >= 0
  AND (SELECT count(*) FROM locked_alerts) >= 0;

-- name: AlertLog_LookupCMDest :one
-- Looks up the destination for a contact method
SELECT
    dest
FROM
    user_contact_methods
WHERE
    id = $1;

-- name: AlertLog_HBIntervalMinutes :one
-- Looks up the heartbeat interval in minutes for a heartbeat monitor
SELECT
    (EXTRACT(EPOCH FROM heartbeat_interval) / 60)::int
FROM
    heartbeat_monitors
WHERE
    id = $1;

-- name: AlertLog_LookupCallbackDest :one
-- Looks up the destination for a callback
SELECT
    coalesce(cm.dest, ch.dest) AS dest
FROM
    outgoing_messages log
    LEFT JOIN user_contact_methods cm ON cm.id = log.contact_method_id
    LEFT JOIN notification_channels ch ON ch.id = log.channel_id
WHERE
    log.id = $1;

-- name: AlertLog_LookupNCDest :one
SELECT
    dest
FROM
    notification_channels
WHERE
    id = $1;

