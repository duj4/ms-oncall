-- name: IntKeyGetServiceID :one
SELECT
    service_id
FROM
    integration_keys
WHERE
    id = $1
    AND type = $2
    AND revoked_at IS NULL
    AND expires_at > integration_key_clock();

-- name: IntKeyCreate :exec
WITH issue AS MATERIALIZED (SELECT integration_key_clock() AS issued_at)
INSERT INTO integration_keys(id, name, type, service_id, external_system_name, created_at, expires_at)
SELECT @id, @name, @type, @service_id, @external_system_name, issued_at,
    issued_at + sqlc.arg(lifetime_days)::integer * interval '24 hours'
FROM issue;

-- name: IntKeyLifecycle :one
WITH decision AS MATERIALIZED (SELECT integration_key_clock()::timestamptz AS observed_at)
SELECT k.created_at, k.expires_at, k.revoked_at, decision.observed_at
FROM integration_keys k JOIN services s ON s.id = k.service_id
CROSS JOIN decision
WHERE k.id = @id
    AND (sqlc.narg(organization_id)::uuid IS NULL OR s.organization_id = sqlc.narg(organization_id));

-- name: IntKeyRevoke :one
UPDATE integration_keys k
SET revoked_at = greatest(integration_key_clock(), k.created_at)
FROM services s
WHERE k.id = @id AND s.id = k.service_id AND k.revoked_at IS NULL
    AND (sqlc.narg(organization_id)::uuid IS NULL OR s.organization_id = sqlc.narg(organization_id))
RETURNING k.audit_resource_id, k.service_id, s.organization_id;

-- name: IntKeyFindOne :one
SELECT
    integration_keys.id,
    integration_keys.name,
    integration_keys.type,
    integration_keys.service_id,
    integration_keys.external_system_name
FROM
    integration_keys
WHERE
    integration_keys.id = $1
    AND (sqlc.narg(organization_id)::uuid IS NULL
        OR EXISTS (SELECT 1 FROM services s
            WHERE s.id = integration_keys.service_id AND s.organization_id = sqlc.narg(organization_id)));

-- name: IntKeyFindByService :many
SELECT
    integration_keys.id,
    integration_keys.name,
    integration_keys.type,
    integration_keys.service_id,
    integration_keys.external_system_name
FROM
    integration_keys
WHERE
    integration_keys.service_id = $1
    AND (sqlc.narg(organization_id)::uuid IS NULL
        OR EXISTS (SELECT 1 FROM services s
            WHERE s.id = integration_keys.service_id AND s.organization_id = sqlc.narg(organization_id)));

-- name: IntKeyDelete :exec
DELETE FROM integration_keys
WHERE id = ANY (@ids::uuid[]);

-- name: IntKeyCheckServiceOrganization :one
SELECT id FROM services
WHERE id = @service_id AND organization_id = @organization_id;

-- name: IntKeyCheckOrganization :one
SELECT k.id FROM integration_keys k
JOIN services s ON s.id = k.service_id
WHERE k.id = @id AND s.organization_id = @organization_id;

-- name: IntKeyDeleteOrganization :execrows
DELETE FROM integration_keys k
USING services s
WHERE k.id = ANY (@ids::uuid[])
    AND s.id = k.service_id AND s.organization_id = @organization_id
    AND (SELECT count(DISTINCT requested_id) FROM unnest(@ids::uuid[]) AS requested(requested_id)) = (
        SELECT count(*) FROM integration_keys matched
        JOIN services parent ON parent.id = matched.service_id
        WHERE matched.id = ANY (@ids::uuid[]) AND parent.organization_id = @organization_id
    );

-- name: IntKeyGetConfig :one
SELECT
    config
FROM
    uik_config
WHERE
    id = $1
FOR UPDATE;

-- name: IntKeySetConfig :exec
INSERT INTO uik_config(id, config)
    VALUES ($1, $2)
ON CONFLICT (id)
    DO UPDATE SET
        config = $2;

-- name: IntKeyDeleteConfig :exec
DELETE FROM uik_config
WHERE id = $1;

-- name: IntKeyGetType :one
SELECT
    type
FROM
    integration_keys
WHERE
    id = $1;

-- name: IntKeyPromoteSecondary :one
UPDATE uik_config c
SET primary_token = c.secondary_token,
    primary_token_hint = c.secondary_token_hint,
    secondary_token = NULL,
    secondary_token_hint = NULL
FROM integration_keys k
WHERE c.id = $1 AND k.id = c.id AND k.type = 'universal'
    AND c.secondary_token IS NOT NULL
    AND k.revoked_at IS NULL AND k.expires_at > integration_key_clock()
RETURNING c.id;

-- name: IntKeyTokenHints :one
SELECT
    primary_token_hint,
    secondary_token_hint
FROM
    uik_config
WHERE
    id = $1;

-- name: IntKeySetToken :one
UPDATE uik_config c
SET primary_token = CASE WHEN c.primary_token IS NULL THEN @token_id ELSE c.primary_token END,
    primary_token_hint = CASE WHEN c.primary_token IS NULL THEN @token_hint ELSE c.primary_token_hint END,
    secondary_token = CASE WHEN c.primary_token IS NOT NULL THEN @token_id ELSE c.secondary_token END,
    secondary_token_hint = CASE WHEN c.primary_token IS NOT NULL THEN @token_hint ELSE c.secondary_token_hint END
FROM integration_keys k
WHERE c.id = @key_id AND k.id = c.id AND k.type = 'universal'
    AND c.secondary_token IS NULL
    AND k.revoked_at IS NULL AND k.expires_at > integration_key_clock()
RETURNING c.id;

-- name: IntKeyUIKValidateService :one
SELECT
    k.service_id
FROM
    uik_config c
    JOIN integration_keys k ON k.id = c.id
WHERE
    c.id = sqlc.arg(key_id)
    AND k.type = 'universal'
    AND k.revoked_at IS NULL
    AND k.expires_at > integration_key_clock()
    AND (c.primary_token = sqlc.arg(token_id)
        OR c.secondary_token = sqlc.arg(token_id));

-- name: IntKeyDeleteSecondaryToken :exec
UPDATE
    uik_config
SET
    secondary_token = NULL,
    secondary_token_hint = NULL
WHERE
    id = $1;

-- name: IntKeyInsertSignalMessage :exec
INSERT INTO pending_signals(dest_id, service_id, params)
    VALUES ($1, $2, $3);
