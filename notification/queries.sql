-- name: NfyLastMessageStatus :one
SELECT
    sqlc.embed(om),
    cm.dest AS cm_dest,
    ch.dest AS ch_dest
FROM
    outgoing_messages om
    LEFT JOIN notification_channels ch ON om.channel_id = ch.id
    LEFT JOIN user_contact_methods cm ON om.contact_method_id = cm.id
WHERE
    message_type = $1
    AND contact_method_id = $2
    AND om.created_at >= $3;

-- name: NfyManyMessageStatus :many
SELECT
    sqlc.embed(om),
    cm.dest AS cm_dest,
    ch.dest AS ch_dest
FROM
    outgoing_messages om
    LEFT JOIN notification_channels ch ON om.channel_id = ch.id
    LEFT JOIN user_contact_methods cm ON om.contact_method_id = cm.id
WHERE
    om.id = ANY ($1::uuid[]);

-- name: NfyOriginalMessageStatus :one
WITH matching_messages AS (
    SELECT msg.id FROM outgoing_messages msg
    WHERE msg.message_type = 'alert_notification' AND msg.alert_id = $1
    UNION
    SELECT n.id
    FROM logical_alert_notification_members member
    JOIN logical_alert_notifications n ON n.id = member.notification_id
    WHERE member.alert_id = $1 AND NOT n.is_bundle AND n.contact_method_id = $2
)
SELECT
    sqlc.embed(om),
    cm.dest AS cm_dest,
    ch.dest AS ch_dest
FROM
    outgoing_messages om
    JOIN matching_messages matching ON matching.id = om.id
    LEFT JOIN notification_channels ch ON om.channel_id = ch.id
    LEFT JOIN user_contact_methods cm ON om.contact_method_id = cm.id
WHERE
    om.sent_at IS NOT NULL
    AND (om.contact_method_id = $2
        OR (om.channel_id = $3 AND EXISTS (
            SELECT 1
            FROM alerts a
            JOIN services svc ON svc.id = a.service_id AND svc.id = om.service_id
            JOIN escalation_policies ep ON ep.id = om.escalation_policy_id AND ep.organization_id = svc.organization_id
            WHERE a.id = om.alert_id
        )))
ORDER BY
    om.sent_at
LIMIT 1;

