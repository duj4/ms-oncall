-- +migrate Up

LOCK TABLE public.user_contact_methods, public.notification_channels,
    public.user_notification_rules, public.escalation_policy_actions,
    public.schedule_data, public.outgoing_messages, public.pending_signals
    IN ACCESS EXCLUSIVE MODE;

-- Preserve routing intent. An operator must explicitly resolve these old
-- references before upgrading a database that still uses them.
-- +migrate StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM public.pending_signals p
        JOIN public.outgoing_messages m ON m.id = p.message_id
        WHERE m.message_type <> 'signal_message'
            OR m.service_id IS DISTINCT FROM p.service_id
            OR m.channel_id IS DISTINCT FROM p.dest_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Signal decommission found an inconsistent outgoing message reference';
    END IF;

    IF EXISTS (
        SELECT FROM public.river_job
        WHERE queue = 'engine-signal-mgr'
            AND kind NOT IN ('signal-manager-cleanup', 'signal-manager-schedule-outgoing-messages')
            AND finalized_at IS NULL
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Signal decommission found unrelated active work in its retired queue';
    END IF;

    IF EXISTS (
        SELECT FROM public.user_notification_rules r
        JOIN public.user_contact_methods cm ON cm.id = r.contact_method_id
        WHERE cm.type = 'SLACK_DM' OR cm.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')
    ) OR EXISTS (
        SELECT FROM public.escalation_policy_actions a
        JOIN public.notification_channels c ON c.id = a.channel_id
        WHERE c.type IN ('SLACK', 'SLACK_USER_GROUP')
            OR c.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')
    ) OR EXISTS (
        SELECT FROM public.schedule_data d
        CROSS JOIN LATERAL jsonb_array_elements(
            CASE WHEN jsonb_typeof(d.data #> '{V1,OnCallNotificationRules}') = 'array'
                THEN d.data #> '{V1,OnCallNotificationRules}' ELSE '[]'::jsonb END
        ) AS r(rule)
        JOIN public.notification_channels c ON lower(r.rule ->> 'ChannelID') = c.id::text
        WHERE c.type IN ('SLACK', 'SLACK_USER_GROUP')
            OR c.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Slack decommission requires disposition of existing notification routing references';
    END IF;
END;
$$;
-- +migrate StatementEnd

-- Retain evidence for intents that never acquired a delivery record. Signal
-- payloads and target identifiers are unnecessary for the disposition receipt.
CREATE TABLE public.signal_decommission_receipt (
    retired_at timestamptz PRIMARY KEY,
    unscheduled_count bigint NOT NULL CHECK (unscheduled_count > 0)
);
INSERT INTO public.signal_decommission_receipt (retired_at, unscheduled_count)
SELECT now(), count(*) FROM public.pending_signals WHERE message_id IS NULL
HAVING count(*) > 0;

-- Pending/sending refers to local work. Completed and provider-queued status
-- still describes what was observed, and earlier history rows are unchanged.
WITH retired AS (
    SELECT m.id
    FROM public.outgoing_messages m
    LEFT JOIN public.user_contact_methods cm ON cm.id = m.contact_method_id
    LEFT JOIN public.notification_channels c ON c.id = m.channel_id
    WHERE m.message_type = 'signal_message'
        OR cm.type = 'SLACK_DM' OR cm.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')
        OR c.type IN ('SLACK', 'SLACK_USER_GROUP')
        OR c.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')
)
UPDATE public.outgoing_messages m
SET last_status = 'failed', last_status_at = now(),
    status_details = 'notification capability retired',
    sending_deadline = NULL, next_retry_at = NULL
FROM retired WHERE m.id = retired.id AND m.last_status IN ('pending', 'sending');

UPDATE public.outgoing_messages m SET next_retry_at = NULL
WHERE m.last_status = 'failed' AND m.next_retry_at IS NOT NULL
    AND (m.message_type = 'signal_message'
        OR EXISTS (SELECT FROM public.user_contact_methods cm WHERE cm.id = m.contact_method_id
            AND (cm.type = 'SLACK_DM' OR cm.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')))
        OR EXISTS (SELECT FROM public.notification_channels c WHERE c.id = m.channel_id
            AND (c.type IN ('SLACK', 'SLACK_USER_GROUP')
                OR c.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup'))));

UPDATE public.river_job SET state = 'cancelled', finalized_at = now()
WHERE kind IN ('signal-manager-cleanup', 'signal-manager-schedule-outgoing-messages')
    AND finalized_at IS NULL;
DELETE FROM public.river_queue WHERE name = 'engine-signal-mgr';

-- Status subscriptions are work for future delivery. Message and Alert
-- history has no dependency on these subscription rows.
DELETE FROM public.alert_status_subscriptions sub
WHERE EXISTS (SELECT FROM public.user_contact_methods cm WHERE cm.id = sub.contact_method_id
        AND (cm.type = 'SLACK_DM' OR cm.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')))
    OR EXISTS (SELECT FROM public.notification_channels c WHERE c.id = sub.channel_id
        AND (c.type IN ('SLACK', 'SLACK_USER_GROUP')
            OR c.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup')));

DROP TABLE public.pending_signals;
DROP FUNCTION public.fn_job_signal();
DROP FUNCTION public.fn_enforce_signals_per_dest_per_service_limit();
DROP FUNCTION public.fn_enforce_signals_per_service_limit();
DELETE FROM public.config_limits WHERE id IN ('pending_signals_per_service', 'pending_signals_per_dest_per_service');
DELETE FROM public.engine_processing_versions WHERE type_id IN ('compat', 'signals');

DELETE FROM public.auth_link_requests WHERE provider_id LIKE 'slack:%';
DELETE FROM public.auth_subjects WHERE provider_id LIKE 'slack:%';
DROP TABLE public.user_slack_data;

-- Keep only verification anchors referenced by history, with no live code.
DELETE FROM public.user_verification_codes v USING public.user_contact_methods cm
WHERE v.contact_method_id = cm.id
    AND (cm.type = 'SLACK_DM' OR cm.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup'))
    AND NOT EXISTS (SELECT FROM public.outgoing_messages m WHERE m.user_verification_code_id = v.id);
UPDATE public.user_verification_codes v SET code = -1, sent = true, expires_at = least(v.expires_at, now())
FROM public.user_contact_methods cm WHERE v.contact_method_id = cm.id
    AND (cm.type = 'SLACK_DM' OR cm.dest ->> 'Type' IN ('builtin-slack-dm', 'builtin-slack-channel', 'builtin-slack-usergroup'));

ALTER TABLE public.auth_subjects ADD CONSTRAINT auth_subjects_no_retired_slack
    CHECK (provider_id NOT LIKE 'slack:%');
ALTER TABLE public.auth_link_requests ADD CONSTRAINT auth_link_requests_no_retired_slack
    CHECK (provider_id NOT LIKE 'slack:%');

-- +migrate StatementBegin
CREATE FUNCTION public.reject_retired_signal_message() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.message_type IS DISTINCT FROM NEW.message_type THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Signal message type is retired';
    END IF;
    RETURN NEW;
END;
$$;
-- +migrate StatementEnd

CREATE TRIGGER reject_retired_signal_message
    BEFORE INSERT OR UPDATE OF message_type ON public.outgoing_messages
    FOR EACH ROW WHEN (NEW.message_type = 'signal_message')
    EXECUTE FUNCTION public.reject_retired_signal_message();

-- +migrate Down
-- +migrate StatementBegin
DO $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Slack and Signal decommission is forward-only';
END;
$$;
-- +migrate StatementEnd
