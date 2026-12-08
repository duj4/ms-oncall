-- +migrate Up

-- +migrate StatementBegin
CREATE FUNCTION public.contact_method_force_webhook_private() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
AS $$
BEGIN
    IF NEW.type = 'WEBHOOK' OR NEW.dest->>'Type' = 'builtin-webhook' THEN
        NEW.private := true;
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd

CREATE TRIGGER trg_z_webhook_contact_method_private
    BEFORE INSERT OR UPDATE ON public.user_contact_methods
    FOR EACH ROW EXECUTE FUNCTION public.contact_method_force_webhook_private();

ALTER TABLE public.user_contact_methods
    ADD CONSTRAINT contact_method_webhook_private_check
    CHECK (private OR (type <> 'WEBHOOK' AND dest->>'Type' IS DISTINCT FROM 'builtin-webhook'))
    NOT VALID;

UPDATE public.user_contact_methods
SET private = true
WHERE NOT private AND (type = 'WEBHOOK' OR dest->>'Type' = 'builtin-webhook');

ALTER TABLE public.user_contact_methods
    VALIDATE CONSTRAINT contact_method_webhook_private_check;

-- +migrate Down

-- Preserve the privacy decision recorded for existing Webhooks on upgrade.
ALTER TABLE public.user_contact_methods
    DROP CONSTRAINT contact_method_webhook_private_check;
DROP TRIGGER trg_z_webhook_contact_method_private ON public.user_contact_methods;
DROP FUNCTION public.contact_method_force_webhook_private();
