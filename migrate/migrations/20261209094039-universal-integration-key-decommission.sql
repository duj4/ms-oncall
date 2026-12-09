-- +migrate Up

LOCK TABLE public.integration_keys, public.uik_config IN ACCESS EXCLUSIVE MODE;

-- Existing keys or config require a separate data disposition. This also
-- catches anomalous config attached to a non-universal key.
-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM public.integration_keys WHERE type = 'universal')
       OR EXISTS (SELECT FROM public.uik_config) THEN
        RAISE EXCEPTION 'Universal Integration Key decommission requires prior disposition of existing keys or configuration';
    END IF;
END;
$$;
-- +migrate StatementEnd

DROP TABLE public.uik_config;

ALTER TYPE public.enum_integration_keys_type RENAME TO enum_integration_keys_type_old;
CREATE TYPE public.enum_integration_keys_type AS ENUM ('grafana', 'generic', 'email', 'site24x7', 'prometheusAlertmanager');
ALTER TABLE public.integration_keys
    ALTER COLUMN type TYPE public.enum_integration_keys_type USING type::text::public.enum_integration_keys_type;
DROP TYPE public.enum_integration_keys_type_old;

-- Keep the enum label as historical Alert attribution. Existing Alerts may
-- continue to change state, but cannot acquire the retired source.
-- +migrate StatementBegin
CREATE FUNCTION public.reject_retired_alert_source() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.source IS DISTINCT FROM NEW.source THEN
        RAISE EXCEPTION 'Universal Integration Key alert source is retired' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd

CREATE TRIGGER reject_retired_alert_source
    BEFORE INSERT OR UPDATE OF source ON public.alerts
    FOR EACH ROW WHEN (NEW.source = 'universal')
    EXECUTE FUNCTION public.reject_retired_alert_source();

-- +migrate Down

DROP TRIGGER reject_retired_alert_source ON public.alerts;
DROP FUNCTION public.reject_retired_alert_source();
ALTER TYPE public.enum_integration_keys_type ADD VALUE 'universal';

-- Only empty schema is restored. No credential or config data is recreated.
CREATE TABLE public.uik_config (
    id uuid PRIMARY KEY REFERENCES public.integration_keys(id) ON DELETE CASCADE,
    config jsonb NOT NULL,
    primary_token uuid UNIQUE,
    primary_token_hint text,
    secondary_token uuid UNIQUE,
    secondary_token_hint text
);
