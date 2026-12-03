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
SELECT
    sqlc.embed(om),
    cm.dest AS cm_dest,
    ch.dest AS ch_dest
FROM
    outgoing_messages om
    LEFT JOIN notification_channels ch ON om.channel_id = ch.id
    LEFT JOIN user_contact_methods cm ON om.contact_method_id = cm.id
WHERE
    message_type = 'alert_notification'
    AND alert_id = $1
    AND sent_at IS NOT NULL
    AND (contact_method_id = $2
        OR (channel_id = $3 AND EXISTS (
            SELECT 1
            FROM alerts a
            JOIN services svc ON svc.id = a.service_id AND svc.id = om.service_id
            JOIN escalation_policies ep ON ep.id = om.escalation_policy_id AND ep.organization_id = svc.organization_id
            WHERE a.id = om.alert_id
        )))
ORDER BY
    sent_at
LIMIT 1;

