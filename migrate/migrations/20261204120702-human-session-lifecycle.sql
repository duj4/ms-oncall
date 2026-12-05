-- +migrate Up

-- A nonvolatile default supplies the transition cutoff without rewriting
-- existing rows. Inserts after this migration have no legacy eligibility.
ALTER TABLE auth_user_sessions
    ADD COLUMN credential_hash bytea,
    ADD COLUMN previous_credential_hash bytea,
    ADD COLUMN last_rotated_at timestamptz,
    ADD COLUMN expired_at timestamptz,
    ADD COLUMN legacy_session_cutoff timestamptz DEFAULT now();

ALTER TABLE auth_user_sessions ALTER COLUMN legacy_session_cutoff DROP DEFAULT;

CREATE FUNCTION human_session_clock() RETURNS timestamptz
    LANGUAGE sql VOLATILE SET search_path = pg_catalog
    AS 'SELECT clock_timestamp()';

CREATE FUNCTION human_session_deadline(
    created timestamptz, last_access timestamptz, last_rotation timestamptz,
    legacy_cutoff timestamptz, has_credential boolean, decision timestamptz
) RETURNS timestamptz
    LANGUAGE sql STABLE SET search_path = pg_catalog
    AS $$
        SELECT CASE
            WHEN NOT isfinite(created) OR created > decision THEN NULL
            WHEN has_credential AND last_rotation IS NOT NULL
                AND (NOT isfinite(last_rotation) OR last_rotation < created OR last_rotation > decision) THEN NULL
            WHEN NOT has_credential
                AND (legacy_cutoff IS NULL OR NOT isfinite(legacy_cutoff) OR created > legacy_cutoff) THEN NULL
            ELSE LEAST(
                created + interval '720 hours',
                CASE
                    WHEN has_credential THEN coalesce(last_rotation, created)
                    WHEN isfinite(last_access) AND last_access >= created AND last_access <= legacy_cutoff
                        AND last_access <= decision THEN last_access
                    ELSE created
                END + interval '168 hours'
            )
        END
    $$;

-- Recheck expiry during commit even if PostgreSQL waited after the update.
-- +migrate StatementBegin
CREATE FUNCTION human_session_check_rotation() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog
    AS $$
    DECLARE
        decision timestamptz := public.human_session_clock();
    BEGIN
        IF (NEW.last_rotated_at <= decision AND decision < public.human_session_deadline(
                OLD.created_at, OLD.last_access_at, OLD.last_rotated_at, OLD.legacy_session_cutoff,
                OLD.credential_hash IS NOT NULL, decision)) IS NOT TRUE THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'human session expired during rotation';
        END IF;
        RETURN NULL;
    END;
    $$;
-- +migrate StatementEnd

CREATE CONSTRAINT TRIGGER human_session_check_rotation
    AFTER UPDATE ON auth_user_sessions DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (OLD.last_rotated_at IS DISTINCT FROM NEW.last_rotated_at)
    EXECUTE FUNCTION human_session_check_rotation();

-- +migrate Down

-- A downgrade must not discard credentials or let an expired legacy session
-- become usable again. Fence old binaries before attempting this operation.
LOCK TABLE auth_user_sessions IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
DECLARE
    decision timestamptz := public.human_session_clock();
BEGIN
    IF EXISTS (
        SELECT 1 FROM auth_user_sessions
        WHERE credential_hash IS NOT NULL OR expired_at IS NOT NULL
            OR (user_id IS NOT NULL
                AND NOT coalesce(decision < public.human_session_deadline(
                    created_at, last_access_at, last_rotated_at, legacy_session_cutoff, false, decision), false))
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'human session state prevents safe schema downgrade';
    END IF;
END
$$;
-- +migrate StatementEnd

DROP TRIGGER human_session_check_rotation ON auth_user_sessions;
DROP FUNCTION human_session_check_rotation();

DROP FUNCTION human_session_deadline(timestamptz, timestamptz, timestamptz, timestamptz, boolean, timestamptz);
DROP FUNCTION human_session_clock();

ALTER TABLE auth_user_sessions
    DROP COLUMN credential_hash,
    DROP COLUMN previous_credential_hash,
    DROP COLUMN last_rotated_at,
    DROP COLUMN expired_at,
    DROP COLUMN legacy_session_cutoff;
