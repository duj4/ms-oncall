-- +migrate Up

-- Home provenance is retained for UIK delivery. A foreign PlatformAdmin
-- may manage the wider set used by traditional keys.
CREATE TABLE organization_expiry_recipients (
    organization_id uuid PRIMARY KEY REFERENCES normal_organizations(organization_id) ON DELETE CASCADE,
    addresses text[] NOT NULL CHECK (cardinality(addresses) <= 32 AND array_position(addresses, NULL) IS NULL),
    home_addresses text[] NOT NULL CHECK (home_addresses <@ addresses AND array_position(home_addresses, NULL) IS NULL),
    revision integer NOT NULL CHECK (revision > 0)
);

CREATE TABLE service_expiry_recipients (
    service_id uuid PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    addresses text[] NOT NULL CHECK (cardinality(addresses) <= 32 AND array_position(addresses, NULL) IS NULL),
    home_addresses text[] NOT NULL CHECK (home_addresses <@ addresses AND array_position(home_addresses, NULL) IS NULL),
    revision integer NOT NULL CHECK (revision > 0)
);

CREATE INDEX integration_keys_expiry_scan_idx ON integration_keys (expires_at, audit_resource_id)
    WHERE revoked_at IS NULL;

CREATE TABLE integration_key_expiry_scan (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    after_expiration timestamptz NOT NULL DEFAULT '-infinity',
    after_key uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'
);
INSERT INTO integration_key_expiry_scan DEFAULT VALUES;

CREATE TABLE integration_key_expiry_reminders (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    key_audit_id uuid NOT NULL REFERENCES integration_keys(audit_resource_id) ON DELETE CASCADE,
    stage smallint NOT NULL CHECK (stage IN (14, 7, 1)),
    destination_digest bytea NOT NULL CHECK (octet_length(destination_digest) = 32),
    stage_end timestamptz NOT NULL CHECK (isfinite(stage_end)),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'sent', 'permanent_failure', 'expired', 'exhausted', 'uncertain')),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 4),
    UNIQUE (key_audit_id, stage, destination_digest)
);
CREATE INDEX integration_key_expiry_reminders_queued_idx ON integration_key_expiry_reminders (id) WHERE state = 'queued';
CREATE INDEX integration_key_expiry_reminders_stage_end_idx ON integration_key_expiry_reminders (stage_end);

ALTER TABLE product_audit_events
    DROP CONSTRAINT product_audit_events_operation_check,
    ADD CONSTRAINT product_audit_events_operation_check CHECK (operation IN (
    'escalation_policy.update', 'escalation_policy_step.create', 'escalation_policy_step.update',
    'escalation_policy_action.create', 'schedule_target.update', 'schedule_rule.create',
    'schedule_rule.update', 'contact_method.create', 'contact_method.update',
    'contact_method.send_verification', 'contact_method.verify', 'contact_method.test',
    'notification_rule.create', 'user_override.create', 'user_override.update',
    'user.create', 'user.update', 'auth_subject.add', 'basic_auth.create', 'basic_auth.update',
    'integration_key.create', 'integration_key.revoke', 'favorite.set', 'favorite.unset',
    'organization.expiry_recipients.update', 'service.expiry_recipients.update',
    'platform_config.update', 'system_limits.update',
    'alert.create','alert.acknowledge','alert.close','alert.escalate','alert.acknowledge_service',
    'alert.close_service','alert.close_matching','alert.integration_ingress'));

-- +migrate Down

-- Stop reminder workers before downgrade. Keep global config revisions in
-- the existing encrypted store so a re-upgrade can recover that policy.
LOCK TABLE integration_key_expiry_scan, integration_key_expiry_reminders,
    organization_expiry_recipients, service_expiry_recipients, product_audit_events, river_job
    IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM organization_expiry_recipients WHERE cardinality(addresses) > 0)
        OR EXISTS (SELECT FROM service_expiry_recipients WHERE cardinality(addresses) > 0)
        OR EXISTS (SELECT FROM integration_key_expiry_reminders)
        OR EXISTS (SELECT FROM river_job WHERE queue = 'integration-key-expiry'
            AND state NOT IN ('completed', 'discarded', 'cancelled'))
        OR EXISTS (SELECT FROM product_audit_events WHERE operation IN (
            'organization.expiry_recipients.update', 'service.expiry_recipients.update'))
    THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'integration key expiry notification downgrade would lose configuration, reminders, or audit history';
    END IF;
END
$$;
-- +migrate StatementEnd

ALTER TABLE product_audit_events
    DROP CONSTRAINT product_audit_events_operation_check,
    ADD CONSTRAINT product_audit_events_operation_check CHECK (operation IN (
    'escalation_policy.update', 'escalation_policy_step.create', 'escalation_policy_step.update',
    'escalation_policy_action.create', 'schedule_target.update', 'schedule_rule.create',
    'schedule_rule.update', 'contact_method.create', 'contact_method.update',
    'contact_method.send_verification', 'contact_method.verify', 'contact_method.test',
    'notification_rule.create', 'user_override.create', 'user_override.update',
    'user.create', 'user.update', 'auth_subject.add', 'basic_auth.create', 'basic_auth.update',
    'integration_key.create', 'integration_key.revoke', 'favorite.set', 'favorite.unset',
    'platform_config.update', 'system_limits.update',
    'alert.create','alert.acknowledge','alert.close','alert.escalate','alert.acknowledge_service',
    'alert.close_service','alert.close_matching','alert.integration_ingress'));

DROP TABLE integration_key_expiry_reminders, integration_key_expiry_scan,
    service_expiry_recipients, organization_expiry_recipients;
DROP INDEX integration_keys_expiry_scan_idx;
