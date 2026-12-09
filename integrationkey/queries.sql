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

-- name: IntKeyCreate :one
WITH issue AS MATERIALIZED (SELECT integration_key_clock() AS issued_at)
INSERT INTO integration_keys(id, name, type, service_id, external_system_name, created_at, expires_at)
SELECT @id, @name, @type, @service_id, @external_system_name, issued_at,
    issued_at + sqlc.arg(lifetime_days)::integer * interval '24 hours'
FROM issue
RETURNING audit_resource_id;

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
    integration_keys.external_system_name,
    integration_keys.audit_resource_id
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
    integration_keys.external_system_name,
    integration_keys.audit_resource_id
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

-- name: IntKeyInsertSignalMessage :exec
INSERT INTO pending_signals(dest_id, service_id, params)
    VALUES ($1, $2, $3);
