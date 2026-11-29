-- +migrate Up

-- Keep the original four-root events and broaden their closed authority
-- projection to the approved Home OrgAdmin Create. Historical rows stay intact.
ALTER TABLE global_root_create_audit_events
  ADD COLUMN parent_step_id uuid,
  ADD CONSTRAINT global_root_create_audit_events_parent_step_check CHECK (
    parent_step_id IS NULL OR (parent_step_id <> '00000000-0000-0000-0000-000000000000'
      AND root_type IN ('schedule','rotation') AND outcome='committed')),
  DROP CONSTRAINT global_root_create_audit_events_authority_role_check,
  ADD CONSTRAINT global_root_create_audit_events_actor_check CHECK (
    authority_role='platform_admin'
    OR (authority_role='org_admin' AND organization_role='ORG_ADMIN'
        AND (target_organization_id IS NULL OR target_organization_id=home_organization_id)));

CREATE TABLE product_audit_events (
  event_id uuid PRIMARY KEY,
  request_id uuid NOT NULL,
  attempt_id uuid NOT NULL,
  operation text NOT NULL CHECK (operation IN (
    'escalation_policy.update', 'escalation_policy_step.create', 'escalation_policy_step.update',
    'escalation_policy_action.create', 'schedule_target.update', 'schedule_rule.create',
    'schedule_rule.update', 'contact_method.create', 'contact_method.update',
    'contact_method.send_verification', 'contact_method.verify', 'contact_method.test',
    'notification_rule.create', 'user_override.create', 'user_override.update',
    'user.create', 'user.update', 'auth_subject.add', 'basic_auth.create', 'basic_auth.update',
    'integration_key.create', 'favorite.set', 'favorite.unset',
    'platform_config.update', 'system_limits.update',
    'alert.create','alert.acknowledge','alert.close','alert.escalate','alert.acknowledge_service',
    'alert.close_service','alert.close_matching','alert.integration_ingress')),
  actor_kind text NOT NULL,
  actor_id uuid,
  authority_source text NOT NULL,
  authority_role text NOT NULL,
  organization_role text NOT NULL,
  actor_home_organization_id uuid,
  target_id uuid,
  target_sequence_id bigint CHECK (target_sequence_id > 0),
  target_organization_id uuid,
  target_owner_id uuid,
  parent_id uuid,
  related_type text CHECK (related_type IN ('service', 'schedule', 'rotation', 'escalation_policy', 'user')),
  related_id uuid,
  resource_version integer CHECK (resource_version > 0),
  field_mask integer NOT NULL DEFAULT 0 CHECK (field_mask >= 0 AND field_mask <= 16383),
  outcome text NOT NULL,
  reason_code text NOT NULL,
  occurred_at timestamptz NOT NULL CHECK (isfinite(occurred_at)),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((actor_kind='unknown' AND actor_id IS NULL AND actor_home_organization_id IS NULL
          AND authority_source='unknown' AND authority_role='unknown' AND organization_role='unknown')
    OR (actor_kind='human' AND actor_id IS NOT NULL AND actor_home_organization_id IS NOT NULL
          AND authority_source='current_local_user_organization_at_admission'
          AND ((authority_role='platform_admin' AND organization_role IN ('NONE','ORG_ADMIN','ORG_MEMBER'))
               OR (authority_role='org_admin' AND organization_role='ORG_ADMIN')
               OR (authority_role='org_member' AND organization_role='ORG_MEMBER')))
    OR (actor_kind='machine' AND actor_id IS NOT NULL AND actor_home_organization_id IS NULL
        AND authority_source='authenticated_service_integration' AND authority_role='service_integration'
        AND organization_role='unknown' AND operation='alert.integration_ingress')),
  CHECK ((outcome='committed' AND reason_code='applied')
    OR (outcome='denied' AND reason_code='authority_denied')
    OR (outcome='validation_failed' AND reason_code='invalid_fields')
    OR (outcome='tx_failed' AND reason_code IN ('begin_failed','write_failed','audit_write_failed','commit_rejected'))
    OR (outcome='commit_unknown' AND reason_code='commit_unconfirmed')
    OR (outcome='rollback_unconfirmed' AND reason_code='rollback_unconfirmed')),
  CHECK (outcome <> 'committed'
    OR (operation IN ('platform_config.update','system_limits.update')
        AND target_id IS NULL AND target_organization_id IS NULL AND target_owner_id IS NULL)
    OR (operation NOT IN ('platform_config.update','system_limits.update') AND target_id IS NOT NULL)),
  CHECK (operation NOT LIKE 'alert.%' OR outcome<>'committed'),
  CHECK (resource_version IS NULL OR operation='platform_config.update'),
  CONSTRAINT product_audit_action_related_target_check CHECK (
    related_id IS NULL OR (related_id <> '00000000-0000-0000-0000-000000000000'
      AND operation='escalation_policy_action.create' AND outcome='committed'
      AND related_type IS NOT NULL AND related_type IN ('schedule','rotation')
      AND parent_id IS NOT NULL))
);
CREATE INDEX product_audit_attempt_idx ON product_audit_events(attempt_id);
CREATE INDEX product_audit_target_org_idx ON product_audit_events(target_organization_id, occurred_at);
CREATE TRIGGER product_audit_no_rewrite
  BEFORE UPDATE OR DELETE OR TRUNCATE ON product_audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION global_root_create_audit_append_only();
REVOKE ALL ON product_audit_events FROM PUBLIC;

-- Drain in-flight legacy Key/History writers before taking the mapping.
LOCK TABLE integration_keys IN SHARE ROW EXCLUSIVE MODE;

-- History remains one row per applicable Alert fact. The subject bridge covers
-- pre-existing rows and never writes old credentials into a new history row.
ALTER TABLE alert_logs
  ADD COLUMN sub_integration_key_audit_id uuid,
  ADD COLUMN product_audit jsonb,
  ADD COLUMN audit_target_organization_id uuid,
  ADD CONSTRAINT alert_logs_product_audit_context_check CHECK (
    (product_audit IS NULL AND audit_target_organization_id IS NULL)
    OR (product_audit IS NOT NULL AND audit_target_organization_id IS NOT NULL
        AND jsonb_typeof(product_audit)='object'
        AND product_audit ?& ARRAY['operation','actor_kind','authority_source','authority_role','request_id','attempt_id','outcome']
        AND product_audit->>'outcome'='committed'
        AND product_audit->>'operation' IN ('alert.create','alert.acknowledge','alert.close','alert.escalate',
          'alert.acknowledge_service','alert.close_service','alert.close_matching','alert.integration_ingress')
        AND (product_audit - ARRAY['operation','actor_kind','actor_id','actor_home_organization_id',
          'authority_source','authority_role','organization_role','request_id','attempt_id','outcome'])='{}'::jsonb)),
  ADD CONSTRAINT alert_logs_product_audit_safe_subject CHECK (
    sub_integration_key_audit_id IS NULL OR sub_integration_key_id IS NULL);
CREATE INDEX alert_logs_integration_audit_id_idx ON alert_logs(sub_integration_key_audit_id);

-- Translate only exact surviving Key identities. This does not supply an
-- event-time Organization or change the original History fact.
UPDATE alert_logs AS history
SET sub_integration_key_audit_id = key.audit_resource_id, sub_integration_key_id = NULL
FROM integration_keys AS key
WHERE history.sub_integration_key_id = key.id;

-- Preserve the same safe identity for legacy rows written after the upgrade
-- by a process still using the old History writer.
CREATE FUNCTION preserve_legacy_alert_history_key_id() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  UPDATE alert_logs
  SET sub_integration_key_audit_id = OLD.audit_resource_id, sub_integration_key_id = NULL
  WHERE sub_integration_key_id = OLD.id;
  RETURN OLD;
END;
$$;
CREATE TRIGGER preserve_legacy_alert_history_key_id
  BEFORE DELETE ON integration_keys FOR EACH ROW
  EXECUTE FUNCTION preserve_legacy_alert_history_key_id();

-- +migrate Down
DO $$
BEGIN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='product audit downgrade refused: preserve audit history';
END;
$$;
