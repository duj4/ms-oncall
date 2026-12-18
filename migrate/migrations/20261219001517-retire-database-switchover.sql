-- +migrate Up

-- The runner also inspects dependencies and the legacy prefix before
-- advancing. Keep both tables locked until both ledger writes commit.
LOCK TABLE public.switchover_state, public.switchover_log IN ACCESS EXCLUSIVE MODE;

-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM public.switchover_log)
        OR (SELECT count(*) FROM public.switchover_state) <> 1
        OR NOT EXISTS (SELECT FROM public.switchover_state
            WHERE ok AND current_state = 'idle'
            AND db_id <> '00000000-0000-0000-0000-000000000000') THEN
        RAISE EXCEPTION 'Preserve legacy database state for operator review';
    END IF;
END;
$$;
-- +migrate StatementEnd

DROP TABLE public.switchover_log RESTRICT;
DROP TABLE public.switchover_state RESTRICT;
DROP TYPE public.enum_switchover_state RESTRICT;
