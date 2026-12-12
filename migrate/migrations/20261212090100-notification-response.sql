-- +migrate Up

ALTER TABLE public.escalation_policy_state ADD COLUMN stage_entry_id uuid;
ALTER TABLE public.escalation_policy_state ADD COLUMN response_recheck_at timestamptz;
CREATE INDEX alert_response_recheck_idx
    ON public.escalation_policy_state (response_recheck_at, alert_id)
    WHERE response_recheck_at IS NOT NULL;

ALTER TABLE public.users ADD COLUMN membership_response_version uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE public.user_contact_methods ADD COLUMN contact_response_version uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE public.notification_policy_cycles
    ADD COLUMN stage_entry_id uuid,
    ADD COLUMN membership_response_version uuid;
ALTER TABLE public.outgoing_messages
    ADD COLUMN stage_entry_id uuid,
    ADD COLUMN membership_response_version uuid,
    ADD COLUMN contact_response_version uuid,
    ADD COLUMN notification_stage_path_id uuid,
    ADD COLUMN response_bundle_organization_id uuid;

-- +migrate StatementBegin
CREATE FUNCTION public.notification_assignment_response_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND
        ROW(OLD.effective_organization_id, OLD.effective_organization_classification,
            OLD.effective_normal_organization_id) IS NOT DISTINCT FROM
        ROW(NEW.effective_organization_id, NEW.effective_organization_classification,
            NEW.effective_normal_organization_id) THEN
        RETURN NULL;
    END IF;
    UPDATE public.users SET membership_response_version = gen_random_uuid()
    WHERE id = CASE WHEN TG_OP = 'DELETE' THEN OLD.user_id ELSE NEW.user_id END;
    RETURN NULL;
END;
$$;
-- +migrate StatementEnd
CREATE TRIGGER notification_assignment_response_version
    AFTER INSERT OR DELETE OR UPDATE ON public.user_organization_assignments
    FOR EACH ROW EXECUTE FUNCTION public.notification_assignment_response_version();

-- +migrate StatementBegin
CREATE FUNCTION public.notification_user_response_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF (OLD.role IN ('user', 'admin')) IS DISTINCT FROM (NEW.role IN ('user', 'admin')) THEN
        NEW.membership_response_version := gen_random_uuid();
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd
CREATE TRIGGER notification_user_response_version BEFORE UPDATE OF role ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.notification_user_response_version();

-- +migrate StatementBegin
CREATE FUNCTION public.notification_contact_response_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF ROW(OLD.user_id, OLD.dest, OLD.disabled, OLD.pending) IS DISTINCT FROM
       ROW(NEW.user_id, NEW.dest, NEW.disabled, NEW.pending) THEN
        NEW.contact_response_version := gen_random_uuid();
    ELSE
        NEW.contact_response_version := OLD.contact_response_version;
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd
CREATE TRIGGER zz_notification_contact_response_version BEFORE UPDATE ON public.user_contact_methods
    FOR EACH ROW EXECUTE FUNCTION public.notification_contact_response_version();

-- +migrate StatementBegin
CREATE FUNCTION public.invalidate_notification_stage_entry() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.escalation_policy_step_id IS NULL OR NEW.escalation_policy_id <> OLD.escalation_policy_id THEN
        NEW.stage_entry_id := NULL;
        NEW.response_recheck_at := NULL;
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd
CREATE TRIGGER invalidate_notification_stage_entry
    BEFORE UPDATE OF escalation_policy_id, escalation_policy_step_id ON public.escalation_policy_state
    FOR EACH ROW EXECUTE FUNCTION public.invalidate_notification_stage_entry();

CREATE TABLE public.notification_stage_recipients (
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    initial boolean NOT NULL DEFAULT true,
    alert_id bigint NOT NULL REFERENCES public.alerts(id) ON DELETE CASCADE,
    stage_entry_id uuid NOT NULL,
    user_id uuid NOT NULL,
    membership_response_version uuid NOT NULL,
    PRIMARY KEY (alert_id, stage_entry_id, user_id, membership_response_version)
);

CREATE INDEX notification_stage_recipient_user_idx
    ON public.notification_stage_recipients (user_id, alert_id, stage_entry_id);

CREATE TABLE public.notification_stage_paths (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id bigint NOT NULL REFERENCES public.alerts(id) ON DELETE CASCADE,
    stage_entry_id uuid NOT NULL,
    cycle_id uuid NOT NULL,
    rule_id uuid NOT NULL,
    user_id uuid NOT NULL,
    membership_response_version uuid NOT NULL,
    contact_method_id uuid NOT NULL,
    contact_response_version uuid NOT NULL,
    delay_minutes integer NOT NULL,
    due_at timestamptz NOT NULL,
    queued_at timestamptz,
    UNIQUE (cycle_id, rule_id, contact_response_version, delay_minutes)
);
CREATE INDEX notification_stage_paths_due_idx ON public.notification_stage_paths (cycle_id, due_at)
    WHERE queued_at IS NULL;
CREATE INDEX notification_stage_paths_alert_idx ON public.notification_stage_paths (alert_id, stage_entry_id);

-- +migrate StatementBegin
CREATE FUNCTION public.notification_stage_path_is_current(path_id uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT path_id IS NULL OR EXISTS (
        SELECT FROM public.notification_stage_paths p
        JOIN public.user_notification_rules r ON r.id = p.rule_id AND r.user_id = p.user_id
            AND r.contact_method_id = p.contact_method_id AND r.delay_minutes = p.delay_minutes
        WHERE p.id = path_id
    );
$$;
-- +migrate StatementEnd

CREATE SEQUENCE public.notification_reply_number_seq AS bigint NO CYCLE;

CREATE TABLE public.logical_alert_notifications (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    contact_method_id uuid NOT NULL,
    membership_response_version uuid NOT NULL,
    contact_response_version uuid NOT NULL,
    provider text NOT NULL,
    reply_number bigint NOT NULL UNIQUE DEFAULT nextval('public.notification_reply_number_seq'),
    reply_nonce text NOT NULL,
    is_bundle boolean NOT NULL,
    original_member_count integer NOT NULL CHECK (original_member_count BETWEEN 1 AND 100),
    first_accepted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER SEQUENCE public.notification_reply_number_seq OWNED BY public.logical_alert_notifications.reply_number;

CREATE TABLE public.logical_alert_notification_members (
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    notification_id uuid NOT NULL REFERENCES public.logical_alert_notifications(id) ON DELETE CASCADE,
    alert_id bigint NOT NULL REFERENCES public.alerts(id) ON DELETE CASCADE,
    service_id uuid NOT NULL,
    stage_entry_id uuid NOT NULL,
    PRIMARY KEY (notification_id, alert_id)
);
CREATE INDEX alert_notification_member_lifecycle_idx
    ON public.logical_alert_notification_members (alert_id, notification_id);

CREATE TABLE public.alert_notification_delivery_attempts (
    id uuid PRIMARY KEY,
    notification_id uuid NOT NULL REFERENCES public.logical_alert_notifications(id) ON DELETE CASCADE,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    confirmed_at timestamptz,
    provider_account_digest bytea NOT NULL CHECK (octet_length(provider_account_digest) = 32),
    recipient_digest bytea NOT NULL CHECK (octet_length(recipient_digest) = 32),
    route_digest bytea CHECK (octet_length(route_digest) = 32),
    provider_message_digest bytea CHECK (octet_length(provider_message_digest) = 32),
    status text NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'accepted', 'failed')),
    UNIQUE (notification_id, id),
    UNIQUE (provider_account_digest, provider_message_digest)
);

CREATE INDEX alert_delivery_attempts_order_idx
    ON public.alert_notification_delivery_attempts (notification_id, started_at, id);

-- A receipt records the first observation of each safe Provider state per
-- attempt. The Alert membership owns its lifetime through the attempt FK.
-- Neither queue failures nor details from Provider payloads are stored here.
CREATE TABLE public.alert_notification_delivery_status_events (
    attempt_id uuid NOT NULL REFERENCES public.alert_notification_delivery_attempts(id) ON DELETE CASCADE,
    status public.enum_outgoing_messages_status NOT NULL
        CHECK (status IN ('queued_remotely', 'sent', 'delivered', 'read', 'failed')),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(observed_at)),
    PRIMARY KEY (attempt_id, status)
);

CREATE TABLE public.alert_notification_response_results (
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    notification_id uuid NOT NULL,
    alert_id bigint NOT NULL,
    action text NOT NULL CHECK (action IN ('acknowledge', 'close', 'escalate')),
    attempt_id uuid NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('applied', 'ineligible', 'no_change')),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (notification_id, alert_id, action),
    FOREIGN KEY (notification_id, alert_id)
        REFERENCES public.logical_alert_notification_members(notification_id, alert_id) ON DELETE CASCADE,
    FOREIGN KEY (notification_id, attempt_id)
        REFERENCES public.alert_notification_delivery_attempts(notification_id, id) ON DELETE CASCADE
);

CREATE INDEX alert_response_result_lifecycle_idx
    ON public.alert_notification_response_results (alert_id, notification_id);

-- The root can outlive the original recipient resources. Only its last
-- Alert member authorizes removing the shared proof and its attempts.
-- +migrate StatementBegin
CREATE FUNCTION public.cleanup_logical_alert_notification() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM FROM public.logical_alert_notifications WHERE id = OLD.notification_id FOR UPDATE;
    IF FOUND AND NOT EXISTS (
        SELECT FROM public.logical_alert_notification_members WHERE notification_id = OLD.notification_id
    ) THEN
        DELETE FROM public.logical_alert_notifications WHERE id = OLD.notification_id;
    END IF;
    RETURN NULL;
END;
$$;
-- +migrate StatementEnd
CREATE TRIGGER cleanup_logical_alert_notification
  AFTER DELETE ON public.logical_alert_notification_members
  FOR EACH ROW EXECUTE FUNCTION public.cleanup_logical_alert_notification();

ALTER TABLE public.product_audit_events
    DROP CONSTRAINT product_audit_events_operation_check,
    DROP CONSTRAINT product_audit_events_check,
    DROP CONSTRAINT product_audit_events_check2,
    ADD CONSTRAINT product_audit_events_check CHECK ((actor_kind = 'unknown'::text AND actor_id IS NULL AND actor_home_organization_id IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role = 'unknown'::text OR actor_kind = 'human'::text AND actor_id IS NOT NULL AND actor_home_organization_id IS NOT NULL AND authority_source = 'current_local_user_organization_at_admission'::text AND (authority_role = 'platform_admin'::text AND (organization_role = ANY (ARRAY['NONE'::text, 'ORG_ADMIN'::text, 'ORG_MEMBER'::text])) OR authority_role = 'org_admin'::text AND organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role = 'ORG_MEMBER'::text) OR actor_kind = 'machine'::text AND actor_id IS NOT NULL AND actor_home_organization_id IS NULL AND authority_source = 'authenticated_service_integration'::text AND authority_role = 'service_integration'::text AND organization_role = 'unknown'::text AND operation = 'alert.integration_ingress'::text) AND represented_human_id IS NULL OR actor_kind = 'machine'::text AND actor_id IS NOT NULL AND represented_human_id IS NOT NULL AND actor_id <> represented_human_id AND actor_home_organization_id IS NOT NULL AND authority_source = 'personal_key_current_local_authority'::text AND (authority_role = 'platform_admin'::text AND (organization_role = ANY (ARRAY['NONE'::text, 'ORG_ADMIN'::text, 'ORG_MEMBER'::text])) OR authority_role = 'org_admin'::text AND organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role = 'ORG_MEMBER'::text) OR (operation = 'notification_response.apply' AND actor_kind = 'machine' AND actor_id IS NOT NULL
       AND represented_human_id IS NULL AND actor_home_organization_id IS NULL
       AND authority_source = 'authenticated_notification_provider'
       AND authority_role = 'notification_provider' AND organization_role = 'unknown')),
    ADD CONSTRAINT product_audit_events_operation_check CHECK (operation = ANY (ARRAY['escalation_policy.update'::text, 'escalation_policy_step.create'::text, 'escalation_policy_step.update'::text, 'escalation_policy_action.create'::text, 'schedule_target.update'::text, 'schedule_rule.create'::text, 'schedule_rule.update'::text, 'contact_method.create'::text, 'contact_method.update'::text, 'contact_method.send_verification'::text, 'contact_method.verify'::text, 'contact_method.test'::text, 'notification_rule.create'::text, 'user_override.create'::text, 'user_override.update'::text, 'user.create'::text, 'user.update'::text, 'auth_subject.add'::text, 'basic_auth.create'::text, 'basic_auth.update'::text, 'integration_key.create'::text, 'integration_key.revoke'::text, 'personal_key.create'::text, 'personal_key.revoke'::text, 'favorite.set'::text, 'favorite.unset'::text, 'organization.expiry_recipients.update'::text, 'service.expiry_recipients.update'::text, 'platform_config.update'::text, 'system_limits.update'::text, 'alert.create'::text, 'alert.acknowledge'::text, 'alert.close'::text, 'alert.escalate'::text, 'alert.acknowledge_service'::text, 'alert.close_service'::text, 'alert.close_matching'::text, 'alert.integration_ingress'::text, 'alert.feedback_update'::text, 'notification_response.apply'::text, 'on_call_directory.platform_update'::text, 'on_call_directory.organization_update'::text, 'on_call_directory.schedule_publish'::text, 'on_call_directory.schedule_withdraw'::text, 'on_call_directory.contact_publish'::text, 'on_call_directory.contact_withdraw'::text, 'on_call_directory.contact_private'::text])),
    ADD CONSTRAINT product_audit_events_check2 CHECK (
        outcome <> 'committed'
        OR (operation IN ('platform_config.update', 'system_limits.update', 'on_call_directory.platform_update')
            AND target_id IS NULL AND target_organization_id IS NULL AND target_owner_id IS NULL)
        OR (operation = 'alert.feedback_update' AND target_id IS NULL AND target_sequence_id IS NOT NULL
            AND target_organization_id IS NOT NULL AND parent_id IS NOT NULL AND target_owner_id IS NULL
            AND (actor_kind = 'human' OR (actor_kind = 'machine' AND represented_human_id IS NOT NULL)))
        OR (operation = 'notification_response.apply' AND actor_kind = 'machine'
            AND authority_source = 'authenticated_notification_provider'
            AND target_id IS NULL AND target_sequence_id IS NOT NULL
            AND target_organization_id IS NOT NULL AND parent_id IS NOT NULL AND target_owner_id IS NOT NULL)
        OR (operation NOT IN ('platform_config.update', 'system_limits.update', 'on_call_directory.platform_update',
                    'alert.feedback_update', 'notification_response.apply') AND target_id IS NOT NULL)
    );

-- +migrate Down

-- +migrate StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Notification response authority migration is forward-only';
END;
$$;
-- +migrate StatementEnd
