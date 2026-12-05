-- +migrate Up

-- Historical keys do not have trustworthy creation timestamps. Check the
-- table while excluding inserts by an older writer, before setting defaults.
LOCK TABLE integration_keys IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM integration_keys) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'integration key lifecycle requires an empty integration_keys table: existing keys have no trustworthy creation or expiration timestamps';
    END IF;
END
$$;
-- +migrate StatementEnd

CREATE FUNCTION integration_key_clock() RETURNS timestamptz
    LANGUAGE sql VOLATILE SET search_path = pg_catalog
    AS 'SELECT clock_timestamp()';

ALTER TABLE integration_keys
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    ADD COLUMN expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '2160 hours'),
    ADD COLUMN revoked_at timestamptz,
    ADD CONSTRAINT integration_key_lifetime CHECK (
        isfinite(created_at) AND isfinite(expires_at)
        AND expires_at >= created_at + interval '24 hours'
        AND expires_at <= created_at + interval '4320 hours'
        AND (revoked_at IS NULL OR (isfinite(revoked_at) AND revoked_at >= created_at)));

-- +migrate StatementBegin
CREATE FUNCTION integration_key_lifecycle_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog
    AS $$
BEGIN
    IF NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
        OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'integration key lifetime cannot be changed';
    END IF;
    RETURN NEW;
END
$$;
-- +migrate StatementEnd

CREATE TRIGGER integration_key_lifecycle_no_change BEFORE UPDATE ON integration_keys
    FOR EACH ROW EXECUTE FUNCTION integration_key_lifecycle_immutable();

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

-- +migrate Down

-- Downgrading a populated table would make expired or revoked credentials
-- usable again. Never remove a committed revocation's audit history.
LOCK TABLE integration_keys, product_audit_events IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM integration_keys) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'integration key lifecycle prevents schema downgrade while keys still exist';
    END IF;
    IF EXISTS (SELECT 1 FROM product_audit_events WHERE operation = 'integration_key.revoke') THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'integration key lifecycle prevents schema downgrade while revocation audit records exist';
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
    'integration_key.create', 'favorite.set', 'favorite.unset',
    'platform_config.update', 'system_limits.update',
    'alert.create','alert.acknowledge','alert.close','alert.escalate','alert.acknowledge_service',
    'alert.close_service','alert.close_matching','alert.integration_ingress'));

DROP TRIGGER integration_key_lifecycle_no_change ON integration_keys;
DROP FUNCTION integration_key_lifecycle_immutable();
DROP FUNCTION integration_key_clock();

ALTER TABLE integration_keys
    DROP CONSTRAINT integration_key_lifetime,
    DROP COLUMN created_at,
    DROP COLUMN expires_at,
    DROP COLUMN revoked_at;
