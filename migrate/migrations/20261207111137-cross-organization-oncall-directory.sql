-- +migrate Up

CREATE TABLE public.on_call_directory_platform_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    allowed_work_domains text[] NOT NULL DEFAULT '{}',
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    CHECK (cardinality(allowed_work_domains) <= 64 AND array_position(allowed_work_domains, NULL) IS NULL)
);

INSERT INTO public.on_call_directory_platform_settings DEFAULT VALUES;

CREATE TABLE public.on_call_directory_organizations (
    organization_id uuid PRIMARY KEY REFERENCES public.normal_organizations (organization_id) ON DELETE CASCADE,
    locator uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    enabled boolean NOT NULL DEFAULT false
);

ALTER TABLE public.schedules ADD CONSTRAINT schedules_id_organization_key UNIQUE (id, organization_id);

CREATE TABLE public.on_call_directory_schedules (
    organization_id uuid NOT NULL REFERENCES public.on_call_directory_organizations (organization_id) ON DELETE CASCADE,
    schedule_id uuid NOT NULL,
    PRIMARY KEY (organization_id, schedule_id),
    FOREIGN KEY (schedule_id, organization_id) REFERENCES public.schedules (id, organization_id) ON DELETE CASCADE
);

ALTER TABLE public.user_contact_methods
    ADD COLUMN directory_target_version uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN directory_verified_at timestamptz,
    ADD COLUMN directory_purpose text,
    ADD COLUMN directory_grant_home uuid,
    ADD COLUMN directory_authority_version bigint,
    ADD CONSTRAINT contact_method_directory_verified_at_check CHECK (isfinite(directory_verified_at)),
    ADD CONSTRAINT contact_method_directory_grant_check CHECK (
        ROW(directory_purpose, directory_grant_home, directory_authority_version) IS NULL
        OR (
            NOT private AND directory_purpose IS NOT NULL AND directory_grant_home IS NOT NULL
            AND directory_authority_version IS NOT NULL AND directory_authority_version > 0
            AND (
                (dest ->> 'Type' = 'builtin-twilio-voice' AND directory_purpose IN ('office_phone','work_mobile','on_call_phone'))
                OR (dest ->> 'Type' = 'builtin-smtp-email' AND directory_purpose = 'work_email')
            ) IS TRUE
        )
    );

ALTER TABLE public.user_verification_codes ADD COLUMN directory_target_version uuid;

-- A destination or owner change invalidates both the receipt and publication permit.
-- A privacy change revokes publication even through a pre-Directory writer.
-- +migrate StatementBegin
CREATE FUNCTION public.on_call_directory_contact_transition() RETURNS trigger
LANGUAGE plpgsql
SET search_path TO pg_catalog
AS $$
DECLARE
    target_changed boolean := ROW(NEW.dest, NEW.type, NEW.value, NEW.user_id)
        IS DISTINCT FROM ROW(OLD.dest, OLD.type, OLD.value, OLD.user_id);
BEGIN
    IF target_changed OR (NEW.pending AND NOT OLD.pending)
        OR (NEW.disabled AND NOT OLD.disabled AND NEW.dest ->> 'Type' = 'builtin-twilio-voice')
    THEN
        NEW.directory_target_version := gen_random_uuid();
        NEW.directory_verified_at := NULL;
    END IF;

    IF target_changed OR (NEW.private AND NOT OLD.private) THEN
        NEW.directory_purpose := NULL;
        NEW.directory_grant_home := NULL;
        NEW.directory_authority_version := NULL;
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd

CREATE TRIGGER trg_z_on_call_directory_contact_transition
BEFORE UPDATE ON public.user_contact_methods
FOR EACH ROW EXECUTE FUNCTION public.on_call_directory_contact_transition();

ALTER TABLE public.product_audit_events
    DROP CONSTRAINT product_audit_events_operation_check,
    DROP CONSTRAINT product_audit_events_check2,
    DROP CONSTRAINT product_audit_events_check4,
    ADD CONSTRAINT product_audit_events_operation_check CHECK (operation = ANY (ARRAY['escalation_policy.update'::text, 'escalation_policy_step.create'::text, 'escalation_policy_step.update'::text, 'escalation_policy_action.create'::text, 'schedule_target.update'::text, 'schedule_rule.create'::text, 'schedule_rule.update'::text, 'contact_method.create'::text, 'contact_method.update'::text, 'contact_method.send_verification'::text, 'contact_method.verify'::text, 'contact_method.test'::text, 'notification_rule.create'::text, 'user_override.create'::text, 'user_override.update'::text, 'user.create'::text, 'user.update'::text, 'auth_subject.add'::text, 'basic_auth.create'::text, 'basic_auth.update'::text, 'integration_key.create'::text, 'integration_key.revoke'::text, 'personal_key.create'::text, 'personal_key.revoke'::text, 'favorite.set'::text, 'favorite.unset'::text, 'organization.expiry_recipients.update'::text, 'service.expiry_recipients.update'::text, 'platform_config.update'::text, 'system_limits.update'::text, 'alert.create'::text, 'alert.acknowledge'::text, 'alert.close'::text, 'alert.escalate'::text, 'alert.acknowledge_service'::text, 'alert.close_service'::text, 'alert.close_matching'::text, 'alert.integration_ingress'::text, 'on_call_directory.platform_update'::text, 'on_call_directory.organization_update'::text, 'on_call_directory.schedule_publish'::text, 'on_call_directory.schedule_withdraw'::text, 'on_call_directory.contact_publish'::text, 'on_call_directory.contact_withdraw'::text, 'on_call_directory.contact_private'::text])),
    ADD CONSTRAINT product_audit_events_check2 CHECK (outcome <> 'committed'::text OR (operation = ANY (ARRAY['platform_config.update'::text, 'system_limits.update'::text, 'on_call_directory.platform_update'::text])) AND target_id IS NULL AND target_organization_id IS NULL AND target_owner_id IS NULL OR (operation <> ALL (ARRAY['platform_config.update'::text, 'system_limits.update'::text, 'on_call_directory.platform_update'::text])) AND target_id IS NOT NULL),
    ADD CONSTRAINT product_audit_events_check4 CHECK (resource_version IS NULL OR operation IN ('platform_config.update', 'on_call_directory.platform_update'));

-- +migrate Down

LOCK TABLE public.on_call_directory_platform_settings, public.on_call_directory_organizations, public.on_call_directory_schedules,
    public.user_contact_methods, public.user_verification_codes, public.product_audit_events
    IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM public.on_call_directory_platform_settings WHERE singleton)
        OR EXISTS (SELECT FROM public.on_call_directory_platform_settings
            WHERE enabled OR cardinality(allowed_work_domains) > 0 OR revision <> 1)
        OR EXISTS (SELECT FROM public.on_call_directory_organizations)
        OR EXISTS (SELECT FROM public.user_contact_methods
            WHERE directory_purpose IS NOT NULL OR directory_verified_at IS NOT NULL)
        OR EXISTS (SELECT FROM public.product_audit_events WHERE operation LIKE 'on_call_directory.%')
    THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'directory downgrade would lose settings, proof or audit history';
    END IF;
END;
$$;
-- +migrate StatementEnd

ALTER TABLE public.product_audit_events
    DROP CONSTRAINT product_audit_events_operation_check,
    DROP CONSTRAINT product_audit_events_check2,
    DROP CONSTRAINT product_audit_events_check4,
    ADD CONSTRAINT product_audit_events_operation_check CHECK (operation = ANY (ARRAY['escalation_policy.update'::text, 'escalation_policy_step.create'::text, 'escalation_policy_step.update'::text, 'escalation_policy_action.create'::text, 'schedule_target.update'::text, 'schedule_rule.create'::text, 'schedule_rule.update'::text, 'contact_method.create'::text, 'contact_method.update'::text, 'contact_method.send_verification'::text, 'contact_method.verify'::text, 'contact_method.test'::text, 'notification_rule.create'::text, 'user_override.create'::text, 'user_override.update'::text, 'user.create'::text, 'user.update'::text, 'auth_subject.add'::text, 'basic_auth.create'::text, 'basic_auth.update'::text, 'integration_key.create'::text, 'integration_key.revoke'::text, 'personal_key.create'::text, 'personal_key.revoke'::text, 'favorite.set'::text, 'favorite.unset'::text, 'organization.expiry_recipients.update'::text, 'service.expiry_recipients.update'::text, 'platform_config.update'::text, 'system_limits.update'::text, 'alert.create'::text, 'alert.acknowledge'::text, 'alert.close'::text, 'alert.escalate'::text, 'alert.acknowledge_service'::text, 'alert.close_service'::text, 'alert.close_matching'::text, 'alert.integration_ingress'::text])),
    ADD CONSTRAINT product_audit_events_check2 CHECK (outcome <> 'committed'::text OR (operation = ANY (ARRAY['platform_config.update'::text, 'system_limits.update'::text])) AND target_id IS NULL AND target_organization_id IS NULL AND target_owner_id IS NULL OR (operation <> ALL (ARRAY['platform_config.update'::text, 'system_limits.update'::text])) AND target_id IS NOT NULL),
    ADD CONSTRAINT product_audit_events_check4 CHECK (resource_version IS NULL OR operation = 'platform_config.update'::text);

DROP TRIGGER trg_z_on_call_directory_contact_transition ON public.user_contact_methods;
DROP FUNCTION public.on_call_directory_contact_transition();
ALTER TABLE public.user_verification_codes DROP COLUMN directory_target_version;
ALTER TABLE public.user_contact_methods
    DROP CONSTRAINT contact_method_directory_grant_check,
    DROP CONSTRAINT contact_method_directory_verified_at_check,
    DROP COLUMN directory_target_version, DROP COLUMN directory_verified_at,
    DROP COLUMN directory_purpose, DROP COLUMN directory_grant_home, DROP COLUMN directory_authority_version;
DROP TABLE public.on_call_directory_schedules, public.on_call_directory_organizations, public.on_call_directory_platform_settings;
ALTER TABLE public.schedules DROP CONSTRAINT schedules_id_organization_key;
