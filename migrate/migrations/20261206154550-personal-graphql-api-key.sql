-- +migrate Up

ALTER TABLE public.users ADD COLUMN personal_key_authority_version bigint NOT NULL DEFAULT 1
    CHECK (personal_key_authority_version > 0);

CREATE FUNCTION public.personal_key_clock() RETURNS timestamptz
    LANGUAGE sql VOLATILE SET search_path = pg_catalog
    AS 'SELECT clock_timestamp()';

CREATE TABLE public.personal_graphql_api_keys (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest)=32),
    home_organization_id uuid NOT NULL,
    organization_role public.ms_oncall_user_organization_role NOT NULL,
    platform_admin boolean NOT NULL,
    authority_version bigint NOT NULL CHECK (authority_version > 0),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    last_used_at timestamptz,
    CONSTRAINT personal_graphql_api_key_lifetime CHECK (
        isfinite(created_at) AND isfinite(expires_at)
        AND expires_at >= created_at + interval '24 hours'
        AND expires_at <= created_at + interval '4320 hours'
        AND (revoked_at IS NULL OR (isfinite(revoked_at) AND revoked_at >= created_at))
        AND (last_used_at IS NULL OR (last_used_at >= created_at AND last_used_at < expires_at)))
);
CREATE INDEX personal_graphql_api_keys_user_idx
    ON public.personal_graphql_api_keys (user_id, created_at, id);
REVOKE ALL ON public.personal_graphql_api_keys FROM PUBLIC;

-- +migrate StatementBegin
CREATE FUNCTION public.personal_key_version_on_user_update() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.role IS DISTINCT FROM OLD.role THEN
        NEW.personal_key_authority_version := OLD.personal_key_authority_version + 1;
    ELSIF NEW.personal_key_authority_version < OLD.personal_key_authority_version THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='Personal Key authority version cannot decrease';
    END IF;
    RETURN NEW;
END
$$;
-- +migrate StatementEnd
CREATE TRIGGER personal_key_version_user_update
    BEFORE UPDATE OF role, personal_key_authority_version ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.personal_key_version_on_user_update();

-- The User row serializes issuance and writes to both sources of authority.
-- Assignment constraints enforce effective classification and scope. The two
-- valid Default mapping outcomes confer identical authority.
-- +migrate StatementBegin
CREATE FUNCTION public.personal_key_version_on_assignment_write() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND ROW(OLD.effective_organization_id, OLD.effective_organization_classification,
        OLD.effective_normal_organization_id, OLD.organization_role) IS NOT DISTINCT FROM
        ROW(NEW.effective_organization_id, NEW.effective_organization_classification,
        NEW.effective_normal_organization_id, NEW.organization_role) THEN
        RETURN NULL;
    END IF;
    UPDATE public.users SET personal_key_authority_version=personal_key_authority_version+1
    WHERE id=CASE WHEN TG_OP='DELETE' THEN OLD.user_id ELSE NEW.user_id END;
    RETURN NULL;
END
$$;
-- +migrate StatementEnd
CREATE TRIGGER personal_key_version_assignment_write
    AFTER INSERT OR UPDATE OR DELETE ON public.user_organization_assignments
    FOR EACH ROW EXECUTE FUNCTION public.personal_key_version_on_assignment_write();

-- +migrate StatementBegin
CREATE FUNCTION public.personal_key_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF ROW(NEW.id,NEW.user_id,NEW.token_digest,NEW.home_organization_id,NEW.organization_role,
           NEW.platform_admin,NEW.authority_version,NEW.name,NEW.created_at,NEW.expires_at)
       IS DISTINCT FROM
       ROW(OLD.id,OLD.user_id,OLD.token_digest,OLD.home_organization_id,OLD.organization_role,
           OLD.platform_admin,OLD.authority_version,OLD.name,OLD.created_at,OLD.expires_at)
       OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
       OR (OLD.last_used_at IS NOT NULL AND (NEW.last_used_at IS NULL OR NEW.last_used_at < OLD.last_used_at)) THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='Personal Key identity or lifecycle cannot be rewritten';
    END IF;
    RETURN NEW;
END
$$;
-- +migrate StatementEnd
CREATE TRIGGER personal_graphql_api_key_immutable
    BEFORE UPDATE ON public.personal_graphql_api_keys
    FOR EACH ROW EXECUTE FUNCTION public.personal_key_immutable();

ALTER TABLE public.product_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT product_audit_events_check,
    ADD CONSTRAINT product_audit_events_check CHECK (
      (((actor_kind='unknown' AND actor_id IS NULL AND actor_home_organization_id IS NULL
          AND authority_source='unknown' AND authority_role='unknown' AND organization_role='unknown')
    OR (actor_kind='human' AND actor_id IS NOT NULL AND actor_home_organization_id IS NOT NULL
          AND authority_source='current_local_user_organization_at_admission'
          AND ((authority_role='platform_admin' AND organization_role IN ('NONE','ORG_ADMIN','ORG_MEMBER'))
               OR (authority_role='org_admin' AND organization_role='ORG_ADMIN')
               OR (authority_role='org_member' AND organization_role='ORG_MEMBER')))
    OR (actor_kind='machine' AND actor_id IS NOT NULL AND actor_home_organization_id IS NULL
        AND authority_source='authenticated_service_integration' AND authority_role='service_integration'
        AND organization_role='unknown' AND operation='alert.integration_ingress')) AND represented_human_id IS NULL)
      OR (actor_kind='machine' AND actor_id IS NOT NULL AND represented_human_id IS NOT NULL
        AND actor_id<>represented_human_id AND actor_home_organization_id IS NOT NULL
        AND authority_source='personal_key_current_local_authority'
        AND ((authority_role='platform_admin' AND organization_role IN ('NONE','ORG_ADMIN','ORG_MEMBER'))
          OR (authority_role='org_admin' AND organization_role='ORG_ADMIN')
          OR (authority_role='org_member' AND organization_role='ORG_MEMBER')))),
    DROP CONSTRAINT product_audit_events_operation_check,
    ADD CONSTRAINT product_audit_events_operation_check CHECK (operation IN (
    'escalation_policy.update', 'escalation_policy_step.create', 'escalation_policy_step.update',
    'escalation_policy_action.create', 'schedule_target.update', 'schedule_rule.create',
    'schedule_rule.update', 'contact_method.create', 'contact_method.update',
    'contact_method.send_verification', 'contact_method.verify', 'contact_method.test',
    'notification_rule.create', 'user_override.create', 'user_override.update',
    'user.create', 'user.update', 'auth_subject.add', 'basic_auth.create', 'basic_auth.update',
    'integration_key.create', 'integration_key.revoke', 'personal_key.create', 'personal_key.revoke', 'favorite.set', 'favorite.unset',
    'organization.expiry_recipients.update', 'service.expiry_recipients.update',
    'platform_config.update', 'system_limits.update',
    'alert.create','alert.acknowledge','alert.close','alert.escalate','alert.acknowledge_service',
    'alert.close_service','alert.close_matching','alert.integration_ingress'));

ALTER TABLE public.alert_logs DROP CONSTRAINT alert_logs_product_audit_context_check,
  ADD CONSTRAINT alert_logs_product_audit_context_check CHECK (
    (product_audit IS NULL AND audit_target_organization_id IS NULL)
    OR (product_audit IS NOT NULL AND audit_target_organization_id IS NOT NULL
        AND jsonb_typeof(product_audit)='object'
        AND product_audit ?& ARRAY['operation','actor_kind','authority_source','authority_role','request_id','attempt_id','outcome']
        AND product_audit->>'outcome'='committed'
        AND product_audit->>'operation' IN ('alert.create','alert.acknowledge','alert.close','alert.escalate',
          'alert.acknowledge_service','alert.close_service','alert.close_matching','alert.integration_ingress')
        AND (product_audit - ARRAY['operation','actor_kind','actor_id','actor_home_organization_id',
          'authority_source','authority_role','organization_role','request_id','attempt_id','outcome','represented_human_id'])='{}'::jsonb
        AND (CASE WHEN product_audit->>'authority_source'='personal_key_current_local_authority'
          THEN product_audit ?& ARRAY['represented_human_id','actor_id','actor_home_organization_id','organization_role']
            AND product_audit->>'actor_kind'='machine'
            AND (product_audit->>'represented_human_id')::uuid<>(product_audit->>'actor_id')::uuid
          ELSE NOT (product_audit ? 'represented_human_id') END) IS TRUE));


ALTER TABLE public.global_root_create_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT global_root_create_audit_events_actor_kind_check,
    ADD CONSTRAINT global_root_create_audit_events_actor_kind_check CHECK (actor_kind IN ('human','machine')),
    DROP CONSTRAINT global_root_create_audit_events_authority_source_check,
    ADD CONSTRAINT global_root_create_audit_events_authority_source_check CHECK (authority_source = CASE WHEN actor_kind='machine' THEN 'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END),
    ADD CONSTRAINT global_root_create_audit_personal_actor CHECK ((actor_kind='machine' AND represented_human_id IS NOT NULL AND represented_human_id<>actor_id) OR (actor_kind<>'machine' AND represented_human_id IS NULL));

ALTER TABLE public.user_cmnr_delete_audit_events
    DROP CONSTRAINT user_cmnr_delete_audit_events_actor_kind_check,
    ADD CONSTRAINT user_cmnr_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    DROP CONSTRAINT user_cmnr_delete_audit_events_represented_human_id_check,
    DROP CONSTRAINT user_cmnr_delete_audit_events_check4,
    ADD CONSTRAINT user_cmnr_delete_audit_events_check4 CHECK ((actor_kind IN ('human','machine') AND actor_id IS NOT NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind='machine' THEN 'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <> '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role = 'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role = 'unknown'::text) IS TRUE),
    DROP CONSTRAINT user_cmnr_delete_authority_versioned,
    ADD CONSTRAINT user_cmnr_delete_authority_versioned CHECK ((schema_version = 1 AND (record_kind <> 'success_witness'::text OR actor_kind = 'internal_system'::text OR actor_kind IN ('human','machine') AND target_org_resolution = 'known_normal'::text AND (authority_role = 'platform_admin'::text OR (authority_role = ANY (ARRAY['org_member'::text, 'org_admin'::text])) AND coalesce(represented_human_id,actor_id) = root_owner_user_id AND home_organization_id = target_organization_id)) IS TRUE OR schema_version = 2 AND (actor_kind = 'internal_system'::text OR actor_kind = 'human'::text AND authority_role = 'platform_admin'::text)) IS TRUE),
    ADD CONSTRAINT user_cmnr_delete_audit_personal_actor CHECK ((actor_kind='machine' AND represented_human_id IS NOT NULL AND represented_human_id<>actor_id) OR (actor_kind<>'machine' AND represented_human_id IS NULL));

-- Personal Key actors on existing audit streams keep the same target and role checks.

ALTER TABLE public.service_update_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT service_update_audit_events_actor_kind_check,
    DROP CONSTRAINT service_update_audit_events_authority_source_check,
    DROP CONSTRAINT service_update_audit_events_check2,
    ADD CONSTRAINT service_update_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT service_update_audit_events_authority_source_check CHECK (authority_source = ANY
        (ARRAY['current_local_user_organization_at_admission'::text, 'personal_key_current_local_authority'::text,
        'trusted_internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT service_update_audit_events_check2 CHECK (actor_kind IN ('human', 'machine') AND actor_id IS NOT
        NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind = 'machine' THEN
        'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND
        ((organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) AND (authority_role =
        'platform_admin'::text OR authority_role = 'org_admin'::text AND organization_role = 'ORG_ADMIN'::text OR
        authority_role = 'org_member'::text AND organization_role = 'ORG_MEMBER'::text) OR organization_role =
        'NONE'::text AND authority_role = 'platform_admin'::text AND home_organization_id =
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (target_organization_id IS NULL OR (target_organization_id <> ALL
        (ARRAY['296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid, '00000000-0000-0000-0000-000000000000'::uuid])))) OR
        actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL AND authority_source =
        'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND organization_role =
        'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id IS NULL AND
        authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role = 'unknown'::text),
    ADD CONSTRAINT service_update_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.service_delete_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT service_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT service_delete_audit_events_check2,
    ADD CONSTRAINT service_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT service_delete_audit_events_check2 CHECK (actor_kind IN ('human', 'machine') AND actor_id IS NOT
        NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind = 'machine' THEN
        'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND
        (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND
        (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text),
    ADD CONSTRAINT service_delete_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.schedule_rotation_update_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT schedule_rotation_update_audit_events_actor_kind_check,
    DROP CONSTRAINT schedule_rotation_update_audit_events_authority_source_check,
    DROP CONSTRAINT schedule_rotation_update_audit_events_check3,
    DROP CONSTRAINT schedule_rotation_update_audit_events_check4,
    ADD CONSTRAINT schedule_rotation_update_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT schedule_rotation_update_audit_events_authority_source_check CHECK (authority_source = ANY
        (ARRAY['current_local_user_organization_at_admission'::text, 'personal_key_current_local_authority'::text,
        'trusted_internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT schedule_rotation_update_audit_events_check3 CHECK (actor_kind IN ('human', 'machine') AND actor_id
        IS NOT NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind = 'machine' THEN
        'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND
        ((organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) AND (authority_role =
        'platform_admin'::text OR authority_role = 'org_admin'::text AND organization_role = 'ORG_ADMIN'::text OR
        authority_role = 'org_member'::text AND organization_role = 'ORG_MEMBER'::text) OR organization_role =
        'NONE'::text AND authority_role = 'platform_admin'::text AND home_organization_id =
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (target_organization_id IS NULL OR (target_organization_id <> ALL
        (ARRAY['296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid, '00000000-0000-0000-0000-000000000000'::uuid])))) OR
        actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL AND authority_source =
        'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND organization_role =
        'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id IS NULL AND
        target_id IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND
        organization_role = 'unknown'::text),
    ADD CONSTRAINT schedule_rotation_update_audit_events_check4 CHECK (outcome <> 'committed'::text OR target_id IS
        NOT NULL AND actor_kind <> 'unknown'::text AND (actor_kind NOT IN ('human', 'machine') OR authority_role =
        'platform_admin'::text OR authority_role = 'org_admin'::text AND home_organization_id = target_organization_id)),
    ADD CONSTRAINT schedule_rotation_update_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.schedule_rotation_delete_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT schedule_rotation_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT schedule_rotation_delete_audit_events_check5,
    DROP CONSTRAINT schedule_rotation_delete_audit_events_check6,
    ADD CONSTRAINT schedule_rotation_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT schedule_rotation_delete_audit_events_check5 CHECK ((actor_kind IN ('human', 'machine') AND
        actor_id IS NOT NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind = 'machine'
        THEN 'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND
        (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND
        (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT schedule_rotation_delete_audit_events_check6 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind IN ('human', 'machine') AND target_org_resolution =
        'known_normal'::text AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        home_organization_id = target_organization_id)) IS TRUE),
    ADD CONSTRAINT schedule_rotation_delete_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.escalation_policy_delete_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT escalation_policy_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT escalation_policy_delete_audit_events_check4,
    DROP CONSTRAINT escalation_policy_delete_audit_events_check5,
    ADD CONSTRAINT escalation_policy_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT escalation_policy_delete_audit_events_check4 CHECK ((actor_kind IN ('human', 'machine') AND
        actor_id IS NOT NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind = 'machine'
        THEN 'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND
        (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND
        (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT escalation_policy_delete_audit_events_check5 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind IN ('human', 'machine') AND target_org_resolution =
        'known_normal'::text AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        home_organization_id = target_organization_id)) IS TRUE),
    ADD CONSTRAINT escalation_policy_delete_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.integration_key_delete_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT integration_key_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT integration_key_delete_audit_events_check2,
    DROP CONSTRAINT integration_key_delete_audit_events_check3,
    ADD CONSTRAINT integration_key_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT integration_key_delete_audit_events_check2 CHECK ((actor_kind IN ('human', 'machine') AND actor_id
        IS NOT NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind = 'machine' THEN
        'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND
        (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND
        (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT integration_key_delete_audit_events_check3 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind IN ('human', 'machine') AND target_org_resolution =
        'known_normal'::text AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        home_organization_id = target_organization_id)) IS TRUE),
    ADD CONSTRAINT integration_key_delete_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.user_override_delete_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT user_override_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT user_override_delete_audit_events_check2,
    DROP CONSTRAINT user_override_delete_audit_events_check3,
    DROP CONSTRAINT user_override_delete_audit_events_check4,
    ADD CONSTRAINT user_override_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'machine'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT user_override_delete_audit_events_check2 CHECK ((actor_kind IN ('human', 'machine') AND actor_id IS
        NOT NULL AND home_organization_id IS NOT NULL AND authority_source = CASE WHEN actor_kind = 'machine' THEN
        'personal_key_current_local_authority' ELSE 'current_local_user_organization_at_admission' END AND
        (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND
        (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT user_override_delete_audit_events_check3 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind IN ('human', 'machine') AND target_org_resolution =
        'known_normal'::text AND home_organization_id = target_organization_id AND home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (authority_role = ANY (ARRAY['org_member'::text,
        'org_admin'::text, 'platform_admin'::text]))) IS TRUE),
    ADD CONSTRAINT user_override_delete_audit_events_check4 CHECK (octet_length((jsonb_build_object('schema_version',
        schema_version, 'event_id', event_id, 'request_id', request_id, 'execution_id', execution_id, 'attempt_id',
        attempt_id, 'record_kind', record_kind, 'operation', operation, 'root_type', root_type, 'root_id', root_id,
        'parent_schedule_id', parent_schedule_id, 'target_organization_id', target_organization_id,
        'target_org_resolution', target_org_resolution, 'before_context', before_context, 'effects', effects,
        'provenance', provenance, 'deletion_mechanism', deletion_mechanism, 'cause', cause, 'actor_kind', actor_kind,
        'actor_id', actor_id, 'home_organization_id', home_organization_id, 'authority_source', authority_source,
        'authority_role', authority_role, 'organization_role', organization_role, 'outcome', outcome, 'reason_code',
        reason_code, 'occurred_at', occurred_at, 'recorded_at', recorded_at) || CASE WHEN actor_kind = 'machine' THEN
        jsonb_build_object('represented_human_id', represented_human_id) ELSE '{}'::jsonb END)::text) <= 4096),
    ADD CONSTRAINT user_override_delete_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.schedule_json_update_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT schedule_json_update_audit_events_check4,
    ADD CONSTRAINT schedule_json_update_audit_events_check4 CHECK (actor_kind = 'internal_system'::text AND actor_id
        IS NULL AND home_organization_id IS NULL AND authority_source = 'trusted_internal_system'::text AND authority_role
        = 'internal_system'::text AND organization_role = 'unknown'::text OR actor_kind IN ('human', 'machine') AND
        actor_id IS NOT NULL AND actor_id <> '00000000-0000-0000-0000-000000000000'::uuid AND home_organization_id IS NOT
        NULL AND home_organization_id <> '00000000-0000-0000-0000-000000000000'::uuid AND authority_source = CASE WHEN
        actor_kind = 'machine' THEN 'personal_key_current_local_authority' ELSE
        'current_local_user_organization_at_admission' END AND (authority_role = 'org_admin'::text AND organization_role =
        'ORG_ADMIN'::text AND home_organization_id = organization_id OR authority_role = 'platform_admin'::text AND
        ((organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) OR organization_role = 'NONE'::text AND
        home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND home_organization_id <> organization_id))),
    ADD CONSTRAINT schedule_json_update_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

ALTER TABLE public.schedule_oncall_update_audit_events
    ADD COLUMN represented_human_id uuid,
    DROP CONSTRAINT schedule_oncall_update_audit_events_check4,
    ADD CONSTRAINT schedule_oncall_update_audit_events_check4 CHECK (actor_kind = 'internal_system'::text AND actor_id
        IS NULL AND home_organization_id IS NULL AND authority_source = 'trusted_internal_system'::text AND authority_role
        = 'internal_system'::text AND organization_role = 'unknown'::text OR actor_kind IN ('human', 'machine') AND
        actor_id IS NOT NULL AND actor_id <> '00000000-0000-0000-0000-000000000000'::uuid AND home_organization_id IS NOT
        NULL AND home_organization_id <> '00000000-0000-0000-0000-000000000000'::uuid AND authority_source = CASE WHEN
        actor_kind = 'machine' THEN 'personal_key_current_local_authority' ELSE
        'current_local_user_organization_at_admission' END AND (authority_role = 'org_admin'::text AND organization_role =
        'ORG_ADMIN'::text AND home_organization_id = organization_id OR authority_role = 'platform_admin'::text AND
        ((organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) OR organization_role = 'NONE'::text AND
        home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND home_organization_id <> organization_id))),
    ADD CONSTRAINT schedule_oncall_update_personal_key_actor CHECK (
        (actor_kind = 'machine' AND represented_human_id IS NOT NULL
         AND represented_human_id <> '00000000-0000-0000-0000-000000000000'
         AND represented_human_id <> actor_id AND actor_id IS NOT NULL
         AND actor_id <> '00000000-0000-0000-0000-000000000000'
         AND authority_role <> 'none')
        OR (actor_kind <> 'machine' AND represented_human_id IS NULL));

-- +migrate Down

LOCK TABLE public.personal_graphql_api_keys, public.product_audit_events, public.alert_logs,
    public.global_root_create_audit_events, public.user_cmnr_delete_audit_events,
    public.service_update_audit_events,
    public.service_delete_audit_events,
    public.schedule_rotation_update_audit_events,
    public.schedule_rotation_delete_audit_events,
    public.escalation_policy_delete_audit_events,
    public.integration_key_delete_audit_events,
    public.user_override_delete_audit_events,
    public.schedule_json_update_audit_events,
    public.schedule_oncall_update_audit_events
    IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM public.personal_graphql_api_keys)
        OR EXISTS (SELECT FROM public.product_audit_events
            WHERE represented_human_id IS NOT NULL OR operation IN ('personal_key.create', 'personal_key.revoke'))
        OR EXISTS (SELECT FROM public.alert_logs WHERE product_audit ? 'represented_human_id')
        OR EXISTS (SELECT FROM public.global_root_create_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.user_cmnr_delete_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.service_update_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.service_delete_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.schedule_rotation_update_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.schedule_rotation_delete_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.escalation_policy_delete_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.integration_key_delete_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.user_override_delete_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.schedule_json_update_audit_events WHERE represented_human_id IS NOT NULL)
        OR EXISTS (SELECT FROM public.schedule_oncall_update_audit_events WHERE represented_human_id IS NOT NULL) THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='Personal Key downgrade would lose credentials or audit history';
    END IF;
END
$$;
-- +migrate StatementEnd

ALTER TABLE public.alert_logs DROP CONSTRAINT alert_logs_product_audit_context_check,
  ADD CONSTRAINT alert_logs_product_audit_context_check CHECK (
    (product_audit IS NULL AND audit_target_organization_id IS NULL)
    OR (product_audit IS NOT NULL AND audit_target_organization_id IS NOT NULL
        AND jsonb_typeof(product_audit)='object'
        AND product_audit ?& ARRAY['operation','actor_kind','authority_source','authority_role','request_id','attempt_id','outcome']
        AND product_audit->>'outcome'='committed'
        AND product_audit->>'operation' IN ('alert.create','alert.acknowledge','alert.close','alert.escalate',
          'alert.acknowledge_service','alert.close_service','alert.close_matching','alert.integration_ingress')
        AND (product_audit - ARRAY['operation','actor_kind','actor_id','actor_home_organization_id',
          'authority_source','authority_role','organization_role','request_id','attempt_id','outcome'])='{}'::jsonb));

ALTER TABLE public.product_audit_events
    DROP CONSTRAINT product_audit_events_check,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT product_audit_events_check CHECK ((actor_kind='unknown' AND actor_id IS NULL AND actor_home_organization_id IS NULL
          AND authority_source='unknown' AND authority_role='unknown' AND organization_role='unknown')
    OR (actor_kind='human' AND actor_id IS NOT NULL AND actor_home_organization_id IS NOT NULL
          AND authority_source='current_local_user_organization_at_admission'
          AND ((authority_role='platform_admin' AND organization_role IN ('NONE','ORG_ADMIN','ORG_MEMBER'))
               OR (authority_role='org_admin' AND organization_role='ORG_ADMIN')
               OR (authority_role='org_member' AND organization_role='ORG_MEMBER')))
    OR (actor_kind='machine' AND actor_id IS NOT NULL AND actor_home_organization_id IS NULL
        AND authority_source='authenticated_service_integration' AND authority_role='service_integration'
        AND organization_role='unknown' AND operation='alert.integration_ingress')),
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

ALTER TABLE public.global_root_create_audit_events
    DROP CONSTRAINT global_root_create_audit_personal_actor,
    DROP CONSTRAINT global_root_create_audit_events_authority_source_check,
    DROP CONSTRAINT global_root_create_audit_events_actor_kind_check,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT global_root_create_audit_events_actor_kind_check CHECK (actor_kind = 'human'::text),
    ADD CONSTRAINT global_root_create_audit_events_authority_source_check CHECK (authority_source = 'current_local_user_organization_at_admission'::text);

ALTER TABLE public.user_cmnr_delete_audit_events
    DROP CONSTRAINT user_cmnr_delete_audit_personal_actor,
    DROP CONSTRAINT user_cmnr_delete_authority_versioned,
    DROP CONSTRAINT user_cmnr_delete_audit_events_check4,
    DROP CONSTRAINT user_cmnr_delete_audit_events_actor_kind_check,
    ADD CONSTRAINT user_cmnr_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT user_cmnr_delete_audit_events_represented_human_id_check CHECK (represented_human_id IS NULL),
    ADD CONSTRAINT user_cmnr_delete_audit_events_check4 CHECK ((actor_kind = 'human'::text AND actor_id IS NOT NULL AND home_organization_id IS NOT NULL AND authority_source = 'current_local_user_organization_at_admission'::text AND (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <> '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role = 'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role = 'unknown'::text) IS TRUE),
    ADD CONSTRAINT user_cmnr_delete_authority_versioned CHECK ((schema_version = 1 AND (record_kind <> 'success_witness'::text OR actor_kind = 'internal_system'::text OR actor_kind = 'human'::text AND target_org_resolution = 'known_normal'::text AND (authority_role = 'platform_admin'::text OR (authority_role = ANY (ARRAY['org_member'::text, 'org_admin'::text])) AND actor_id = root_owner_user_id AND home_organization_id = target_organization_id)) IS TRUE OR schema_version = 2 AND (actor_kind = 'internal_system'::text OR actor_kind = 'human'::text AND authority_role = 'platform_admin'::text)) IS TRUE);

ALTER TABLE public.service_update_audit_events
    DROP CONSTRAINT service_update_personal_key_actor,
    DROP CONSTRAINT service_update_audit_events_actor_kind_check,
    DROP CONSTRAINT service_update_audit_events_authority_source_check,
    DROP CONSTRAINT service_update_audit_events_check2,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT service_update_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT service_update_audit_events_authority_source_check CHECK (authority_source = ANY
        (ARRAY['current_local_user_organization_at_admission'::text, 'trusted_internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT service_update_audit_events_check2 CHECK (actor_kind = 'human'::text AND actor_id IS NOT NULL AND
        home_organization_id IS NOT NULL AND authority_source = 'current_local_user_organization_at_admission'::text AND
        ((organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) AND (authority_role =
        'platform_admin'::text OR authority_role = 'org_admin'::text AND organization_role = 'ORG_ADMIN'::text OR
        authority_role = 'org_member'::text AND organization_role = 'ORG_MEMBER'::text) OR organization_role =
        'NONE'::text AND authority_role = 'platform_admin'::text AND home_organization_id =
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (target_organization_id IS NULL OR (target_organization_id <> ALL
        (ARRAY['296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid, '00000000-0000-0000-0000-000000000000'::uuid])))) OR
        actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL AND authority_source =
        'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND organization_role =
        'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id IS NULL AND
        authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role = 'unknown'::text);

ALTER TABLE public.service_delete_audit_events
    DROP CONSTRAINT service_delete_personal_key_actor,
    DROP CONSTRAINT service_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT service_delete_audit_events_check2,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT service_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT service_delete_audit_events_check2 CHECK (actor_kind = 'human'::text AND actor_id IS NOT NULL AND
        home_organization_id IS NOT NULL AND authority_source = 'current_local_user_organization_at_admission'::text AND
        (home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND
        (authority_role = ANY (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text);

ALTER TABLE public.schedule_rotation_update_audit_events
    DROP CONSTRAINT schedule_rotation_update_personal_key_actor,
    DROP CONSTRAINT schedule_rotation_update_audit_events_actor_kind_check,
    DROP CONSTRAINT schedule_rotation_update_audit_events_authority_source_check,
    DROP CONSTRAINT schedule_rotation_update_audit_events_check3,
    DROP CONSTRAINT schedule_rotation_update_audit_events_check4,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT schedule_rotation_update_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT schedule_rotation_update_audit_events_authority_source_check CHECK (authority_source = ANY
        (ARRAY['current_local_user_organization_at_admission'::text, 'trusted_internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT schedule_rotation_update_audit_events_check3 CHECK (actor_kind = 'human'::text AND actor_id IS NOT
        NULL AND home_organization_id IS NOT NULL AND authority_source =
        'current_local_user_organization_at_admission'::text AND ((organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text) OR organization_role = 'NONE'::text AND authority_role = 'platform_admin'::text AND
        home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (target_organization_id IS NULL OR
        (target_organization_id <> ALL (ARRAY['296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid,
        '00000000-0000-0000-0000-000000000000'::uuid])))) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND
        home_organization_id IS NULL AND authority_source = 'trusted_internal_system'::text AND authority_role =
        'internal_system'::text AND organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS
        NULL AND home_organization_id IS NULL AND target_id IS NULL AND authority_source = 'unknown'::text AND
        authority_role = 'unknown'::text AND organization_role = 'unknown'::text),
    ADD CONSTRAINT schedule_rotation_update_audit_events_check4 CHECK (outcome <> 'committed'::text OR target_id IS
        NOT NULL AND actor_kind <> 'unknown'::text AND (actor_kind <> 'human'::text OR authority_role =
        'platform_admin'::text OR authority_role = 'org_admin'::text AND home_organization_id = target_organization_id));

ALTER TABLE public.schedule_rotation_delete_audit_events
    DROP CONSTRAINT schedule_rotation_delete_personal_key_actor,
    DROP CONSTRAINT schedule_rotation_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT schedule_rotation_delete_audit_events_check5,
    DROP CONSTRAINT schedule_rotation_delete_audit_events_check6,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT schedule_rotation_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT schedule_rotation_delete_audit_events_check5 CHECK ((actor_kind = 'human'::text AND actor_id IS NOT
        NULL AND home_organization_id IS NOT NULL AND authority_source =
        'current_local_user_organization_at_admission'::text AND (home_organization_id =
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND (authority_role = ANY
        (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT schedule_rotation_delete_audit_events_check6 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind = 'human'::text AND target_org_resolution =
        'known_normal'::text AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        home_organization_id = target_organization_id)) IS TRUE);

ALTER TABLE public.escalation_policy_delete_audit_events
    DROP CONSTRAINT escalation_policy_delete_personal_key_actor,
    DROP CONSTRAINT escalation_policy_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT escalation_policy_delete_audit_events_check4,
    DROP CONSTRAINT escalation_policy_delete_audit_events_check5,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT escalation_policy_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT escalation_policy_delete_audit_events_check4 CHECK ((actor_kind = 'human'::text AND actor_id IS NOT
        NULL AND home_organization_id IS NOT NULL AND authority_source =
        'current_local_user_organization_at_admission'::text AND (home_organization_id =
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND (authority_role = ANY
        (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT escalation_policy_delete_audit_events_check5 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind = 'human'::text AND target_org_resolution =
        'known_normal'::text AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        home_organization_id = target_organization_id)) IS TRUE);

ALTER TABLE public.integration_key_delete_audit_events
    DROP CONSTRAINT integration_key_delete_personal_key_actor,
    DROP CONSTRAINT integration_key_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT integration_key_delete_audit_events_check2,
    DROP CONSTRAINT integration_key_delete_audit_events_check3,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT integration_key_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT integration_key_delete_audit_events_check2 CHECK ((actor_kind = 'human'::text AND actor_id IS NOT
        NULL AND home_organization_id IS NOT NULL AND authority_source =
        'current_local_user_organization_at_admission'::text AND (home_organization_id =
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND (authority_role = ANY
        (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT integration_key_delete_audit_events_check3 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind = 'human'::text AND target_org_resolution =
        'known_normal'::text AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        home_organization_id = target_organization_id)) IS TRUE);

ALTER TABLE public.user_override_delete_audit_events
    DROP CONSTRAINT user_override_delete_personal_key_actor,
    DROP CONSTRAINT user_override_delete_audit_events_actor_kind_check,
    DROP CONSTRAINT user_override_delete_audit_events_check2,
    DROP CONSTRAINT user_override_delete_audit_events_check3,
    DROP CONSTRAINT user_override_delete_audit_events_check4,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT user_override_delete_audit_events_actor_kind_check CHECK (actor_kind = ANY (ARRAY['human'::text, 'internal_system'::text, 'unknown'::text])),
    ADD CONSTRAINT user_override_delete_audit_events_check2 CHECK ((actor_kind = 'human'::text AND actor_id IS NOT
        NULL AND home_organization_id IS NOT NULL AND authority_source =
        'current_local_user_organization_at_admission'::text AND (home_organization_id =
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND organization_role = 'NONE'::text AND (authority_role = ANY
        (ARRAY['platform_admin'::text, 'none'::text])) OR home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (organization_role = ANY (ARRAY['ORG_ADMIN'::text,
        'ORG_MEMBER'::text])) AND (authority_role = 'platform_admin'::text OR authority_role = 'org_admin'::text AND
        organization_role = 'ORG_ADMIN'::text OR authority_role = 'org_member'::text AND organization_role =
        'ORG_MEMBER'::text)) OR actor_kind = 'internal_system'::text AND actor_id IS NULL AND home_organization_id IS NULL
        AND authority_source = 'trusted_internal_system'::text AND authority_role = 'internal_system'::text AND
        organization_role = 'unknown'::text OR actor_kind = 'unknown'::text AND actor_id IS NULL AND home_organization_id
        IS NULL AND authority_source = 'unknown'::text AND authority_role = 'unknown'::text AND organization_role =
        'unknown'::text) IS TRUE),
    ADD CONSTRAINT user_override_delete_audit_events_check3 CHECK ((record_kind <> 'success_witness'::text OR
        actor_kind = 'internal_system'::text OR actor_kind = 'human'::text AND target_org_resolution =
        'known_normal'::text AND home_organization_id = target_organization_id AND home_organization_id <>
        '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND (authority_role = ANY (ARRAY['org_member'::text,
        'org_admin'::text, 'platform_admin'::text]))) IS TRUE),
    ADD CONSTRAINT user_override_delete_audit_events_check4 CHECK (octet_length(jsonb_build_object('schema_version',
        schema_version, 'event_id', event_id, 'request_id', request_id, 'execution_id', execution_id, 'attempt_id',
        attempt_id, 'record_kind', record_kind, 'operation', operation, 'root_type', root_type, 'root_id', root_id,
        'parent_schedule_id', parent_schedule_id, 'target_organization_id', target_organization_id,
        'target_org_resolution', target_org_resolution, 'before_context', before_context, 'effects', effects,
        'provenance', provenance, 'deletion_mechanism', deletion_mechanism, 'cause', cause, 'actor_kind', actor_kind,
        'actor_id', actor_id, 'home_organization_id', home_organization_id, 'authority_source', authority_source,
        'authority_role', authority_role, 'organization_role', organization_role, 'outcome', outcome, 'reason_code',
        reason_code, 'occurred_at', occurred_at, 'recorded_at', recorded_at)::text) <= 4096);

ALTER TABLE public.schedule_json_update_audit_events
    DROP CONSTRAINT schedule_json_update_personal_key_actor,
    DROP CONSTRAINT schedule_json_update_audit_events_check4,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT schedule_json_update_audit_events_check4 CHECK (actor_kind = 'internal_system'::text AND actor_id
        IS NULL AND home_organization_id IS NULL AND authority_source = 'trusted_internal_system'::text AND authority_role
        = 'internal_system'::text AND organization_role = 'unknown'::text OR actor_kind = 'human'::text AND actor_id IS
        NOT NULL AND actor_id <> '00000000-0000-0000-0000-000000000000'::uuid AND home_organization_id IS NOT NULL AND
        home_organization_id <> '00000000-0000-0000-0000-000000000000'::uuid AND authority_source =
        'current_local_user_organization_at_admission'::text AND (authority_role = 'org_admin'::text AND organization_role
        = 'ORG_ADMIN'::text AND home_organization_id = organization_id OR authority_role = 'platform_admin'::text AND
        ((organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) OR organization_role = 'NONE'::text AND
        home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND home_organization_id <> organization_id)));

ALTER TABLE public.schedule_oncall_update_audit_events
    DROP CONSTRAINT schedule_oncall_update_personal_key_actor,
    DROP CONSTRAINT schedule_oncall_update_audit_events_check4,
    DROP COLUMN represented_human_id,
    ADD CONSTRAINT schedule_oncall_update_audit_events_check4 CHECK (actor_kind = 'internal_system'::text AND actor_id
        IS NULL AND home_organization_id IS NULL AND authority_source = 'trusted_internal_system'::text AND authority_role
        = 'internal_system'::text AND organization_role = 'unknown'::text OR actor_kind = 'human'::text AND actor_id IS
        NOT NULL AND actor_id <> '00000000-0000-0000-0000-000000000000'::uuid AND home_organization_id IS NOT NULL AND
        home_organization_id <> '00000000-0000-0000-0000-000000000000'::uuid AND authority_source =
        'current_local_user_organization_at_admission'::text AND (authority_role = 'org_admin'::text AND organization_role
        = 'ORG_ADMIN'::text AND home_organization_id = organization_id OR authority_role = 'platform_admin'::text AND
        ((organization_role = ANY (ARRAY['ORG_ADMIN'::text, 'ORG_MEMBER'::text])) OR organization_role = 'NONE'::text AND
        home_organization_id = '296e2656-7221-53fe-bd0a-832d24ccfd03'::uuid AND home_organization_id <> organization_id)));

DROP TABLE public.personal_graphql_api_keys;
DROP FUNCTION public.personal_key_immutable();
DROP FUNCTION public.personal_key_clock();
DROP TRIGGER personal_key_version_assignment_write ON public.user_organization_assignments;
DROP FUNCTION public.personal_key_version_on_assignment_write();
DROP TRIGGER personal_key_version_user_update ON public.users;
DROP FUNCTION public.personal_key_version_on_user_update();
ALTER TABLE public.users DROP COLUMN personal_key_authority_version;
