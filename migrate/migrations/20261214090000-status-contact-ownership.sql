-- +migrate Up

-- Assignment triggers update users with only pg_catalog on the search path.
-- Resolve the status contact in the same schema even for nested updates.
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.fn_enforce_status_update_same_user() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    _cm_user_id uuid;
BEGIN
    IF NEW.alert_status_log_contact_method_id IS NULL THEN
        RETURN NEW;
    END IF;

    SELECT user_id INTO _cm_user_id
    FROM public.user_contact_methods
    WHERE id = NEW.alert_status_log_contact_method_id;

    -- The deferrable foreign key checks existence.
    IF NEW.id <> _cm_user_id THEN
        RAISE 'wrong user_id' USING ERRCODE='check_violation', CONSTRAINT='alert_status_user_id_match';
    END IF;

    RETURN NEW;
END;
$$;
-- +migrate StatementEnd

-- +migrate Down

-- +migrate StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Status contact ownership fix is forward-only';
END;
$$;
-- +migrate StatementEnd
