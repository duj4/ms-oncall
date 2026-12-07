-- name: ContactMethodAdd :exec
INSERT INTO user_contact_methods(id, name, dest, disabled, user_id, enable_status_updates, private)
    VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ContactMethodUpdate :exec
UPDATE
    user_contact_methods
SET
    name = $2,
    disabled = $3,
    enable_status_updates = $4,
    private = $5
WHERE
    id = $1;

-- name: ContactMethodCompareAndSwapGatewayDest :execresult
UPDATE
    user_contact_methods
SET
    dest = @replacement_dest
WHERE
    id = @id
    AND dest = @expected_dest;

-- name: DeleteContactMethod :exec
DELETE FROM user_contact_methods
WHERE id = ANY ($1::uuid[]);

-- name: DeleteContactMethodsOwnedBy :one
-- Lock the complete existing set before checking ownership. Missing IDs remain
-- a no-op; duplicates are set members. The final DELETE is owner constrained.
WITH targets AS MATERIALIZED (
    SELECT id, user_id
    FROM user_contact_methods
    WHERE id = ANY (@ids::uuid[])
    ORDER BY id
    FOR UPDATE
), ownership AS (
    SELECT count(*) FILTER (WHERE user_id <> @user_id::uuid) = 0 AS allowed
    FROM targets
), deleted AS (
    DELETE FROM user_contact_methods
    WHERE id IN (SELECT id FROM targets)
        AND user_id = @user_id::uuid
        AND (SELECT allowed FROM ownership)
    RETURNING id
)
SELECT allowed FROM ownership;

-- name: ContactMethodFineOne :one
SELECT
    *
FROM
    user_contact_methods
WHERE
    id = $1;

-- name: ContactMethodFindOneUpdate :one
SELECT
    *
FROM
    user_contact_methods
WHERE
    id = $1
FOR UPDATE;

-- name: ContactMethodFindMany :many
SELECT
    *
FROM
    user_contact_methods
WHERE
    id = ANY ($1::uuid[]);

-- name: ContactMethodFindAll :many
SELECT
    *
FROM
    user_contact_methods
WHERE
    user_id = $1;

-- name: ContactMethodLookupUserID :many
SELECT DISTINCT
    user_id
FROM
    user_contact_methods
WHERE
    id = ANY ($1::uuid[]);

-- name: ContactMethodEnableDisable :one
UPDATE
    user_contact_methods
SET
    disabled = $2,
    directory_verified_at = CASE WHEN $2 AND dest ->> 'Type' = 'builtin-twilio-voice'
        THEN NULL ELSE directory_verified_at END,
    directory_target_version = CASE WHEN $2 AND dest ->> 'Type' = 'builtin-twilio-voice'
        THEN gen_random_uuid() ELSE directory_target_version END
WHERE
    dest = $1
RETURNING
    id;

-- name: ContactMethodMetaDest :one
SELECT
    coalesce(metadata, '{}'),
    now()::timestamptz AS now
FROM
    user_contact_methods
WHERE
    dest = $1;

-- name: ContactMethodUpdateMetaDest :exec
UPDATE
    user_contact_methods
SET
    metadata = jsonb_set(jsonb_set(metadata, '{CarrierV1}', @carrier_v1::jsonb), '{CarrierV1,UpdatedAt}',('"' || NOW()::timestamptz AT TIME ZONE 'UTC' || '"')::jsonb)
WHERE
    dest = $1;
