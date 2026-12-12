-- +migrate Up

-- The pre-existing unbounded setting becomes the maximum finite repeat.
UPDATE public.escalation_policies SET repeat = 9 WHERE repeat = -1;
ALTER TABLE public.escalation_policies
    ADD CONSTRAINT escalation_policies_repeat_check CHECK (repeat BETWEEN 0 AND 9);

ALTER TABLE public.alerts ADD COLUMN closed_at timestamptz;
UPDATE public.alerts a SET closed_at = m.closed_at
FROM public.alert_metrics m
WHERE a.id = m.alert_id AND a.service_id = m.service_id AND a.status = 'closed'
    AND isfinite(m.closed_at) AND m.closed_at >= a.created_at;
ALTER TABLE public.alerts ADD CONSTRAINT alerts_closed_at_check
    CHECK (closed_at IS NULL OR (status = 'closed' AND isfinite(closed_at)));

-- +migrate StatementBegin
CREATE FUNCTION public.record_alert_closed_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'closed' THEN
        NEW.closed_at := NULL;
    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.status <> 'closed' THEN
            NEW.closed_at := clock_timestamp();
        ELSE
            NEW.closed_at := OLD.closed_at;
        END IF;
    ELSE
        NEW.closed_at := clock_timestamp();
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd
CREATE TRIGGER record_alert_closed_at BEFORE INSERT OR UPDATE OF status, closed_at
    ON public.alerts FOR EACH ROW EXECUTE FUNCTION public.record_alert_closed_at();

DROP INDEX public.idx_alert_cleanup;
CREATE INDEX idx_alert_cleanup ON public.alerts (closed_at, id) WHERE status = 'closed' AND closed_at IS NOT NULL;

-- Scope manual keys separately from provider ingress while preserving the
-- original user/auto key and its versions within the manual namespace.
UPDATE public.alerts SET dedup_key = 'manual-' || dedup_key
WHERE source = 'manual' AND split_part(dedup_key, ':', 1) IN ('auto', 'user');

ALTER TABLE public.product_audit_events
    DROP CONSTRAINT product_audit_events_operation_check,
    DROP CONSTRAINT product_audit_events_check2,
    DROP CONSTRAINT product_audit_events_check3,
    ADD CONSTRAINT product_audit_events_operation_check CHECK (operation = ANY (ARRAY['escalation_policy.update'::text, 'escalation_policy_step.create'::text, 'escalation_policy_step.update'::text, 'escalation_policy_action.create'::text, 'schedule_target.update'::text, 'schedule_rule.create'::text, 'schedule_rule.update'::text, 'contact_method.create'::text, 'contact_method.update'::text, 'contact_method.send_verification'::text, 'contact_method.verify'::text, 'contact_method.test'::text, 'notification_rule.create'::text, 'user_override.create'::text, 'user_override.update'::text, 'user.create'::text, 'user.update'::text, 'auth_subject.add'::text, 'basic_auth.create'::text, 'basic_auth.update'::text, 'integration_key.create'::text, 'integration_key.revoke'::text, 'personal_key.create'::text, 'personal_key.revoke'::text, 'favorite.set'::text, 'favorite.unset'::text, 'organization.expiry_recipients.update'::text, 'service.expiry_recipients.update'::text, 'platform_config.update'::text, 'system_limits.update'::text, 'alert.create'::text, 'alert.acknowledge'::text, 'alert.close'::text, 'alert.escalate'::text, 'alert.acknowledge_service'::text, 'alert.close_service'::text, 'alert.close_matching'::text, 'alert.integration_ingress'::text, 'alert.feedback_update'::text, 'on_call_directory.platform_update'::text, 'on_call_directory.organization_update'::text, 'on_call_directory.schedule_publish'::text, 'on_call_directory.schedule_withdraw'::text, 'on_call_directory.contact_publish'::text, 'on_call_directory.contact_withdraw'::text, 'on_call_directory.contact_private'::text])),
    ADD CONSTRAINT product_audit_events_check2 CHECK (
        outcome <> 'committed'
        OR (operation IN ('platform_config.update', 'system_limits.update', 'on_call_directory.platform_update')
            AND target_id IS NULL AND target_organization_id IS NULL AND target_owner_id IS NULL)
        OR (operation = 'alert.feedback_update' AND target_id IS NULL AND target_sequence_id IS NOT NULL
            AND target_organization_id IS NOT NULL AND parent_id IS NOT NULL AND target_owner_id IS NULL
            AND (actor_kind = 'human' OR (actor_kind = 'machine' AND represented_human_id IS NOT NULL)))
        OR (operation NOT IN ('platform_config.update', 'system_limits.update', 'on_call_directory.platform_update', 'alert.feedback_update')
            AND target_id IS NOT NULL)
    ),
    ADD CONSTRAINT product_audit_events_check3 CHECK (
        operation NOT LIKE 'alert.%' OR operation = 'alert.feedback_update' OR outcome <> 'committed'
    );

-- +migrate Down

-- Retention can remove records and the old binaries cannot enforce the new
-- authority and audit contracts after they have been used.
-- +migrate StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Alert operations migration is forward-only';
END;
$$;
-- +migrate StatementEnd
