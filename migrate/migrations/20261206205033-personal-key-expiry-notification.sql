-- +migrate Up

CREATE INDEX personal_graphql_api_keys_expiry_idx ON public.personal_graphql_api_keys (expires_at, id)
    WHERE revoked_at IS NULL;

CREATE TABLE public.personal_key_expiry_scan (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    after_expiration timestamptz NOT NULL DEFAULT '1970-01-01 00:00:00+00',
    after_key uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'
);
INSERT INTO public.personal_key_expiry_scan DEFAULT VALUES;

CREATE TABLE public.personal_key_expiry_reminders (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    key_id uuid NOT NULL REFERENCES public.personal_graphql_api_keys(id) ON DELETE CASCADE,
    stage smallint NOT NULL CHECK (stage IN (14, 7, 1)),
    destination_digest bytea NOT NULL CHECK (octet_length(destination_digest)=32),
    stage_end timestamptz NOT NULL,
    retain_until timestamptz NOT NULL CHECK (retain_until>stage_end),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 4),
    next_attempt_at timestamptz,
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','sent','expired','permanent_failure','exhausted','uncertain')),
    UNIQUE (key_id, stage, destination_digest)
);
CREATE INDEX personal_key_expiry_pending_idx ON public.personal_key_expiry_reminders (stage_end) WHERE state='queued';
CREATE INDEX personal_key_expiry_retention_idx ON public.personal_key_expiry_reminders (retain_until);
REVOKE ALL ON public.personal_key_expiry_scan, public.personal_key_expiry_reminders FROM PUBLIC;

-- +migrate Down

-- Stop Personal Key reminder workers before downgrade.
LOCK TABLE public.personal_key_expiry_scan, public.personal_key_expiry_reminders, public.river_job
    IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM public.personal_key_expiry_reminders)
        OR EXISTS (SELECT FROM public.river_job WHERE queue='personal-key-expiry'
            AND state NOT IN ('completed','discarded','cancelled'))
    THEN
        RAISE EXCEPTION USING ERRCODE='55000',
            MESSAGE='Personal Key expiry downgrade would lose reminders or pending jobs';
    END IF;
END
$$;
-- +migrate StatementEnd

DROP TABLE public.personal_key_expiry_reminders, public.personal_key_expiry_scan;
DROP INDEX public.personal_graphql_api_keys_expiry_idx;
