package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/target/goalert/engine/message"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/retry"
	"github.com/target/goalert/util/log"
)

// The existing bundler/deduplicator records child -> parent in status_details.
// Walk those persisted links, including nested bundles and duplicate alerts.
// UNION terminates even a malformed cycle. Every bundle must have children and
// every alert must independently resolve to the same actual Service. A legacy
// bundle whose source evidence has disappeared is deliberately rejected.
const relatedAlertMessages = `
WITH RECURSIVE related AS (
    SELECT m.id, m.message_type, m.contact_method_id, m.channel_id, m.user_id, m.escalation_policy_id,
        m.service_id, m.alert_id, m.alert_log_id, m.last_status, m.status_details
    FROM outgoing_messages m WHERE m.id = $1
    UNION
    SELECT c.id, c.message_type, c.contact_method_id, c.channel_id, c.user_id, c.escalation_policy_id,
        c.service_id, c.alert_id, c.alert_log_id, c.last_status, c.status_details
    FROM outgoing_messages c
    JOIN related p ON c.last_status = 'bundled' AND c.status_details = p.id::text
)
`

const alertRecipientQuery = relatedAlertMessages + `
SELECT cm.user_id, s.organization_id, coalesce(
    m.last_status = 'sending'
    AND m.message_type = $2
    AND m.contact_method_id = $3
    AND m.channel_id IS NULL
    AND cm.user_id = $4
    AND cm.dest = $5::jsonb
    AND NOT cm.disabled
    AND m.service_id IS NOT DISTINCT FROM nullif($6, '')::uuid
    AND coalesce(m.alert_id, 0) = $7
    AND coalesce(m.alert_log_id, 0) = $8
    AND (SELECT CASE WHEN m.message_type = 'alert_notification' THEN bool_or(allowed) ELSE bool_and(allowed) END
        FROM (SELECT coalesce(
            (intent.membership_response_version IS NULL OR intent.membership_response_version = u.membership_response_version)
            AND (intent.contact_response_version IS NULL OR intent.contact_response_version = cm.contact_response_version)
            AND public.notification_stage_path_is_current(intent.notification_stage_path_id)
            AND r.contact_method_id = cm.id
            AND r.channel_id IS NULL
            AND r.user_id = cm.user_id
            AND (r.service_id = s.id OR r.message_type = 'alert_status_update' AND r.service_id IS NULL)
            AND CASE r.message_type
                WHEN 'alert_notification' THEN
                    a.id IS NOT NULL AND a.service_id = s.id AND r.alert_log_id IS NULL
                    AND (m.message_type <> 'alert_notification'
                        OR a.id = m.alert_id AND intent.stage_entry_id IS NOT DISTINCT FROM m.stage_entry_id)
                WHEN 'alert_status_update' THEN
                    r.id = m.id AND a.id IS NOT NULL AND a.service_id = s.id
                    AND l.alert_id = a.id
                WHEN 'alert_notification_bundle' THEN
                    m.message_type <> 'alert_notification'
                    AND r.alert_id IS NULL AND r.alert_log_id IS NULL
                    AND EXISTS (SELECT 1 FROM related c
                        WHERE c.last_status = 'bundled' AND c.status_details = r.id::text)
                ELSE false
            END, false) AS allowed
            FROM related r
            JOIN outgoing_messages intent ON intent.id = r.id
            LEFT JOIN alerts a ON a.id = r.alert_id
            LEFT JOIN alert_logs l ON l.id = r.alert_log_id) intents)
    AND (m.message_type <> 'alert_notification_bundle'
        OR EXISTS (SELECT 1 FROM related WHERE message_type = 'alert_notification')),
    false)
FROM outgoing_messages m
JOIN user_contact_methods cm ON cm.id = m.contact_method_id
JOIN users u ON u.id = cm.user_id
LEFT JOIN alerts root_alert ON root_alert.id = m.alert_id
JOIN services s ON s.id = coalesce(m.service_id, root_alert.service_id)
WHERE m.id = $1
`

const separateChangedNotificationPaths = relatedAlertMessages + `
, leaves AS MATERIALIZED (
    SELECT m.id, public.notification_stage_path_is_current(m.notification_stage_path_id) AS current
    FROM related r JOIN outgoing_messages m ON m.id = r.id
    WHERE m.id <> $1 AND m.last_status = 'bundled' AND m.message_type = 'alert_notification'
)
UPDATE outgoing_messages m
SET last_status = CASE WHEN leaf.current THEN 'pending'::enum_outgoing_messages_status ELSE 'failed' END,
    last_status_at = now(), status_details = CASE WHEN leaf.current THEN '' ELSE 'notification_path_changed' END,
    next_retry_at = NULL
FROM leaves leaf
WHERE m.id = leaf.id AND m.last_status = 'bundled' AND EXISTS (SELECT FROM leaves WHERE NOT current)
`

// Channels have no Organization owner. Authorize the alert's persisted
// Service and escalation-policy relationship on every attempt, including
// intents queued before the escalation manager began enforcing this relation.
// Queue aggregation can attach stale intents to a valid message, or the other
// way around. Discard stale children and return eligible children of a rejected
// alert to the queue. An eligible bundle still represents the same Service.
const escalationChannelQuery = relatedAlertMessages + `
, root AS (
    SELECT id, message_type FROM related
    WHERE id = $1 AND message_type = $2 AND channel_id = $3 AND service_id = $4 AND last_status = 'sending'
), leaves AS (
    SELECT r.id, coalesce(r.channel_id = $3 AND r.service_id = $4
        AND a.service_id = s.id AND ep.organization_id = s.organization_id, false) AS allowed
    FROM related r
    LEFT JOIN alerts a ON a.id = r.alert_id
    LEFT JOIN services s ON s.id = r.service_id
    LEFT JOIN escalation_policies ep ON ep.id = r.escalation_policy_id
    WHERE r.message_type = 'alert_notification'
), decision AS (
    SELECT EXISTS (SELECT 1 FROM leaves l WHERE l.allowed
        AND (l.id = root.id OR root.message_type = 'alert_notification_bundle')) AS allowed
    FROM root
), rejected AS (
    UPDATE outgoing_messages m
    SET last_status = 'failed', last_status_at = now(), status_details = 'notification_recipient_org_denied',
        cycle_id = NULL, next_retry_at = NULL
    FROM leaves l, decision
    WHERE m.id = l.id AND m.id <> $1 AND m.last_status = 'bundled' AND NOT l.allowed
), orphaned AS (
    UPDATE outgoing_messages m
    SET last_status = 'pending', last_status_at = now(), status_details = '', next_retry_at = NULL,
        fired_at = NULL, sent_at = NULL, sending_deadline = NULL, provider_msg_id = NULL, provider_seq = 0
    FROM leaves l, decision
    WHERE m.id = l.id AND m.id <> $1 AND m.last_status = 'bundled' AND l.allowed AND NOT decision.allowed
)
SELECT coalesce((SELECT allowed FROM decision), false)
`

// Keep the underlying database error out of formatting/logging while retaining
// cancellation and the existing temporary-error classification for retries.
type recipientAuthorityError struct{ cause error }

func (recipientAuthorityError) Error() string { return "notification_authority_unavailable" }
func (recipientAuthorityError) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "notification_authority_unavailable")
}
func (e recipientAuthorityError) Is(target error) bool { return errors.Is(e.cause, target) }
func (e recipientAuthorityError) Temporary() bool      { return retry.IsTemporaryError(e.cause) }

func (p *Engine) guardAlertRecipient(ctx context.Context, msg *message.Message) (*notification.SendResult, error) {
	if !msg.DestID.IsUserCM() {
		return p.guardEscalationChannel(ctx, msg)
	}
	switch msg.Type {
	case notification.MessageTypeAlert, notification.MessageTypeAlertStatus, notification.MessageTypeAlertBundle:
	default:
		return nil, nil
	}

	reject := func(reason string) (*notification.SendResult, error) {
		log.Logf(log.WithField(ctx, "Reason", reason), "notification recipient rejected")
		return &notification.SendResult{ID: msg.ID, Status: notification.Status{
			State: notification.StateFailedPerm, Details: reason,
		}}, nil
	}
	ids := []string{msg.ID, msg.UserID}
	if msg.Type != notification.MessageTypeAlertStatus || msg.ServiceID != "" {
		ids = append(ids, msg.ServiceID)
	}
	for _, id := range ids {
		value, err := uuid.Parse(id)
		if err != nil || value == uuid.Nil {
			return reject("notification_recipient_invalid")
		}
	}

	// Each actual send attempt observes fresh committed authority in a consistent
	// snapshot. Release the transaction before any provider network IO.
	// This is not a fence against concurrent external assignment SQL after it.
	tx, err := p.b.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: msg.Type != notification.MessageTypeAlertBundle})
	if err != nil {
		return nil, recipientAuthorityError{cause: err}
	}
	defer func() { _ = tx.Rollback() }()

	var ownerID, orgID uuid.UUID
	var valid bool
	err = tx.QueryRowContext(ctx, alertRecipientQuery, msg.ID, msg.Type, msg.DestID.CMID,
		msg.UserID, msg.Dest, msg.ServiceID, msg.AlertID, msg.AlertLogID).Scan(&ownerID, &orgID, &valid)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("notification_recipient_invalid")
	}
	if err != nil {
		return nil, recipientAuthorityError{cause: err}
	}
	if !valid {
		if msg.Type == notification.MessageTypeAlertBundle {
			// Break the old queue link. Each surviving leaf must pass its own
			// dispatch guard, including current Service and recipient authority.
			if _, err := tx.ExecContext(ctx, separateChangedNotificationPaths, msg.ID); err != nil {
				return nil, recipientAuthorityError{cause: err}
			}
			if err := tx.Commit(); err != nil {
				return nil, recipientAuthorityError{cause: err}
			}
		}
		return reject("notification_recipient_invalid")
	}
	err = organization.NewStore(p.b.db).ValidateUserOrganizationTx(ctx, tx, ownerID, orgID)
	if errors.Is(err, organization.ErrNotFound) {
		return reject("notification_recipient_org_denied")
	}
	if err != nil {
		return nil, recipientAuthorityError{cause: err}
	}
	if err = tx.Commit(); err != nil {
		return nil, recipientAuthorityError{cause: err}
	}
	return nil, nil
}

func (p *Engine) guardEscalationChannel(ctx context.Context, msg *message.Message) (*notification.SendResult, error) {
	if !msg.DestID.NCID.Valid || (msg.Type != notification.MessageTypeAlert && msg.Type != notification.MessageTypeAlertBundle) {
		return nil, nil
	}
	var allowed bool
	err := p.b.db.QueryRowContext(ctx, escalationChannelQuery, msg.ID, msg.Type, msg.DestID.NCID, msg.ServiceID).Scan(&allowed)
	if err != nil {
		return nil, recipientAuthorityError{cause: err}
	}
	if allowed {
		return nil, nil
	}
	const reason = "notification_recipient_org_denied"
	log.Logf(log.WithField(ctx, "Reason", reason), "escalation channel rejected")
	return &notification.SendResult{ID: msg.ID, Status: notification.Status{
		State: notification.StateFailedPerm, Details: reason,
	}}, nil
}
