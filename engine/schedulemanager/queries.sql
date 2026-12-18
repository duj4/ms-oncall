-- name: SchedMgrNCDedupMapping :many
-- Returns the mapping of old notification channel IDs to new notification channel IDs.
SELECT
    old_id,
    new_id
FROM
    notification_channel_duplicates;

-- name: SchedMgrDataIDs :many
-- Returns all schedule IDs that have an entry in the schedule_data table.
SELECT
    schedule_id
FROM
    schedule_data
ORDER BY schedule_id;

-- name: SchedMgrGetData :one
-- Returns the data for a single schedule.
SELECT
    data
FROM
    schedule_data
WHERE
    schedule_id = $1
FOR UPDATE;

-- name: SchedMgrSetDataV1Rules :exec
-- Sets the .V1.OnCallNotificationRules for a schedule.
UPDATE
    schedule_data
SET
    data = jsonb_set(data, '{V1,OnCallNotificationRules}', $2)
WHERE
    schedule_id = $1;

-- name: SchedMgrRules :many
SELECT
    rule.*,
    coalesce(rule.tgt_user_id, part.user_id) AS resolved_user_id
FROM
    schedule_rules rule
    JOIN schedules sched ON sched.id = rule.schedule_id
    LEFT JOIN rotations rot ON rot.id = rule.tgt_rotation_id AND rot.organization_id = sched.organization_id
    LEFT JOIN rotation_state rState ON rState.rotation_id = rot.id
    LEFT JOIN rotation_participants part ON part.id = rState.rotation_participant_id AND part.rotation_id = rot.id
WHERE
    (sqlc.narg(schedule_ids)::uuid[] IS NULL OR rule.schedule_id = ANY(sqlc.narg(schedule_ids)::uuid[]))
    AND coalesce(rule.tgt_user_id, part.user_id) NOTNULL;

-- name: SchedMgrOverrides :many
-- Match the half-open intervals used to reject conflicting overrides.
SELECT
    add_user_id,
    remove_user_id,
    tgt_schedule_id
FROM
    user_overrides
WHERE
    (sqlc.narg(schedule_ids)::uuid[] IS NULL OR tgt_schedule_id = ANY(sqlc.narg(schedule_ids)::uuid[]))
    AND start_time <= now() AND end_time > now();

-- name: SchedMgrRosterSources :many
SELECT sched.id, sched.time_zone,
    coalesce(data.data, '{"V1":{"TemporarySchedules":null,"OnCallNotificationRules":null}}'::jsonb)::jsonb AS schedule_data
FROM schedules sched
LEFT JOIN schedule_data data ON data.schedule_id = sched.id
WHERE sched.id = ANY(sqlc.arg(schedule_ids)::uuid[]);

-- name: SchedMgrDataForUpdate :many
SELECT
    schedule_id,
    data
FROM
    schedule_data
WHERE
    data NOTNULL
ORDER BY schedule_id
FOR UPDATE;

-- name: SchedMgrSetData :exec
UPDATE
    schedule_data
SET
    data = $2
WHERE
    schedule_id = $1;

-- name: SchedMgrTimezones :many
SELECT
    id,
    time_zone
FROM
    schedules;

-- name: SchedMgrOnCall :many
SELECT
    schedule_id,
    user_id
FROM
    schedule_on_call_users
WHERE
    end_time ISNULL;

-- name: SchedMgrVerifyUsers :many
-- Returns the subset of the given user IDs that exist in the users table.
SELECT
    id
FROM
    users
WHERE
    id = ANY (sqlc.arg(user_ids)::uuid[]);

-- name: SchedMgrStartOnCall :exec
INSERT INTO schedule_on_call_users(schedule_id, start_time, user_id)
SELECT
    $1,
    now(),
    $2
FROM
    users
WHERE
    id = $2;

-- name: SchedMgrEndOnCall :exec
UPDATE
    schedule_on_call_users
SET
    end_time = now()
WHERE
    schedule_id = $1
    AND user_id = $2
    AND end_time ISNULL;

-- name: SchedMgrInsertMessage :exec
INSERT INTO outgoing_messages(id, message_type, channel_id, schedule_id)
    VALUES ($1, 'schedule_on_call_notification', $2, $3);


-- name: Now :one
SELECT now()::timestamptz;
