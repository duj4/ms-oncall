package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/target/goalert/config"
	"github.com/target/goalert/engine/message"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/nfymsg"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
)

type notificationMember struct {
	alertID int64
	service uuid.UUID
	stage   uuid.UUID
}

type alertDelivery struct {
	nfymsg.AlertDelivery
	count    int
	isBundle bool
	single   notificationMember
}

func responsiveAlert(msg *message.Message) bool {
	return msg.DestID.IsUserCM() &&
		(msg.Dest.Type == twilio.DestTypeTwilioSMS || msg.Dest.Type == twilio.DestTypeTwilioVoice) &&
		(msg.Type == notification.MessageTypeAlert && msg.StageEntry.Valid && msg.BundleOrganization.Valid ||
			msg.Type == notification.MessageTypeAlertBundle && msg.BundleOrganization.Valid)
}

func responseDigest(identity ...string) []byte {
	digest := sha256.Sum256([]byte(strings.Join(identity, "\x00")))
	return digest[:]
}

func (p *Engine) prepareAlertDelivery(ctx context.Context, msg *message.Message) (alertDelivery, error) {
	var delivery alertDelivery
	account := config.FromContext(ctx).Twilio.AccountSID
	recipient := msg.Dest.Args[twilio.FieldPhoneNumber]
	tx, err := p.b.db.BeginTx(ctx, nil)
	if err != nil {
		return delivery, err
	}
	defer func() { _ = tx.Rollback() }()
	id, userID, cmID := uuid.MustParse(msg.ID), uuid.MustParse(msg.UserID), msg.DestID.CMID.UUID

	// The existing queue's bundle links are delivery intents. Resolve them
	// during admission only. Callback queries use the sealed member relation.
	intents := relatedAlertMessages + `
		SELECT DISTINCT alert_id FROM related
		WHERE message_type = 'alert_notification' AND alert_id IS NOT NULL
		ORDER BY alert_id`
	rows, err := tx.QueryContext(ctx, intents, id)
	if err != nil {
		return delivery, err
	}
	var ids []int64
	for rows.Next() {
		var target int64
		if err := rows.Scan(&target); err != nil {
			_ = rows.Close()
			return delivery, err
		}
		ids = append(ids, target)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return delivery, err
	}
	if len(ids) == 0 {
		return delivery, notification.ErrResponseUnavailable
	}
	if err := gadb.New(tx).Alert_LockManyAlertServices(ctx, ids); err != nil {
		return delivery, err
	}
	if err := lockNotificationStages(ctx, tx, ids); err != nil {
		return delivery, err
	}
	if err := lockNotificationRecipient(ctx, tx, userID, cmID); err != nil {
		return delivery, err
	}

	var org, membership, cmVersion uuid.UUID
	const recipientQuery = `
		SELECT affiliation.effective_organization_id, u.membership_response_version, cm.contact_response_version
		FROM user_contact_methods cm
		JOIN users u ON u.id = cm.user_id
		JOIN (` + organization.CurrentUserOrganizationsQuery + `) affiliation ON affiliation.id = u.id
		JOIN outgoing_messages m ON m.contact_method_id = cm.id AND m.user_id = u.id
		WHERE cm.id = $1 AND u.id = $2 AND cm.dest = $3::jsonb
		  AND NOT cm.disabled AND NOT cm.pending
		  AND m.id = $4 AND m.channel_id IS NULL AND m.last_status = 'sending'
		  AND m.message_type = $5`
	err = tx.QueryRowContext(ctx, recipientQuery, cmID, userID, msg.Dest, id, msg.Type).Scan(&org, &membership, &cmVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return delivery, notification.ErrResponseUnavailable
	}
	if err != nil {
		return delivery, err
	}

	queuedBundle := msg.Type == notification.MessageTypeAlertBundle
	var unbundled int64
	if queuedBundle {
		result, err := tx.ExecContext(ctx, relatedAlertMessages+`
			UPDATE outgoing_messages m
			SET last_status = 'pending', status_details = '', next_retry_at = NULL
			FROM related r
			JOIN alerts a ON a.id = r.alert_id AND a.status <> 'closed'
			LEFT JOIN escalation_policy_state es ON es.alert_id = a.id
			WHERE m.id = r.id AND m.last_status = 'bundled'
			  AND m.user_id = $2 AND m.contact_method_id = $3
			  AND m.membership_response_version = $4 AND m.contact_response_version = $5
			  AND (a.status = 'active' OR es.stage_entry_id IS DISTINCT FROM m.stage_entry_id)
			  AND EXISTS (SELECT FROM notification_policy_cycles cycle
				WHERE cycle.id = m.cycle_id AND cycle.multi_ack
				  AND NOT EXISTS (SELECT FROM alert_logs l
				    WHERE l.alert_id = a.id AND l.event = 'acknowledged'
				      AND l.sub_user_id = m.user_id AND l.timestamp > cycle.started_at))`,
			id, userID, cmID, membership, cmVersion)
		if err != nil {
			return delivery, err
		}
		unbundled, err = result.RowsAffected()
		if err != nil {
			return delivery, err
		}
	}

	const eligible = relatedAlertMessages + `
		SELECT DISTINCT a.id, s.id, e.stage_entry_id
		FROM related r
		JOIN outgoing_messages m ON m.id = r.id
		JOIN alerts a ON a.id = m.alert_id
		JOIN services s ON s.id = a.service_id AND s.id = m.service_id
		JOIN escalation_policy_state e ON e.alert_id = a.id AND e.service_id = s.id
		JOIN escalation_policies ep ON ep.id = s.escalation_policy_id AND ep.id = e.escalation_policy_id
		JOIN escalation_policy_steps step ON step.id = e.escalation_policy_step_id AND step.escalation_policy_id = ep.id
		WHERE (a.status = 'triggered' OR a.status = 'active' AND NOT $7::boolean AND step.multi_ack)
		  AND r.message_type = 'alert_notification'
		  AND ep.organization_id = s.organization_id AND s.organization_id = $2
		  AND m.escalation_policy_id = ep.id
		  AND m.user_id = $3 AND m.contact_method_id = $4 AND m.channel_id IS NULL
		  AND m.membership_response_version = $5 AND m.contact_response_version = $6
		  AND public.notification_stage_path_is_current(m.notification_stage_path_id)
		  AND e.stage_entry_id = m.stage_entry_id AND e.escalation_policy_step_id IS NOT NULL
		ORDER BY a.id`
	members, err := queryNotificationMembers(ctx, tx, eligible, id, org, userID, cmID, membership, cmVersion, queuedBundle)
	if err != nil {
		return delivery, err
	}

	var number int64
	var nonce string
	var originalCount int
	err = tx.QueryRowContext(ctx, `
		SELECT reply_number, reply_nonce, original_member_count, is_bundle FROM logical_alert_notifications
		WHERE id = $1 AND organization_id = $2 AND user_id = $3 AND contact_method_id = $4
		   AND membership_response_version = $5 AND contact_response_version = $6 AND provider = $7
		FOR UPDATE`, id, org, userID, cmID, membership, cmVersion, msg.Dest.Type).Scan(&number, &nonce, &originalCount, &delivery.isBundle)
	switch {
	case err == nil:
		frozen, err := queryNotificationMembers(ctx, tx, selectNotificationMembers, id)
		if err != nil {
			return delivery, err
		}
		if len(members) != originalCount || !sameNotificationMembers(frozen, members) {
			if err := requeueNotificationMembers(ctx, tx, msg, members); err != nil {
				return delivery, err
			}
			if err := tx.Commit(); err != nil {
				return delivery, err
			}
			return delivery, notification.ErrResponseUnavailable
		}
	case errors.Is(err, sql.ErrNoRows):
		if len(members) == 0 || len(members) > 100 {
			if unbundled > 0 {
				if err := tx.Commit(); err != nil {
					return delivery, err
				}
			}
			return delivery, notification.ErrResponseUnavailable
		}
		if msg.BundleOrganization.Valid && msg.BundleOrganization.UUID != org {
			return delivery, notification.ErrResponseUnavailable
		}
		value, err := rand.Int(rand.Reader, big.NewInt(10_000_000_000))
		if err != nil {
			return delivery, err
		}
		nonce = fmt.Sprintf("%010d", value.Int64())
		// The queue type describes the delivery intents. Only the first seal
		// decides the response contract from the distinct, eligible Alerts.
		delivery.isBundle = len(members) > 1
		err = tx.QueryRowContext(ctx, `
			INSERT INTO logical_alert_notifications
				(id, organization_id, user_id, contact_method_id, membership_response_version,
				contact_response_version, provider, reply_nonce, original_member_count, is_bundle, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (id) DO NOTHING RETURNING reply_number`,
			id, org, userID, cmID, membership, cmVersion, msg.Dest.Type, nonce, len(members),
			delivery.isBundle, msg.CreatedAt).Scan(&number)
		if errors.Is(err, sql.ErrNoRows) {
			return delivery, notification.ErrResponseUnavailable
		}
		if err != nil {
			return delivery, err
		}
		for _, m := range members {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO logical_alert_notification_members (notification_id, alert_id, service_id, stage_entry_id)
				VALUES ($1,$2,$3,$4)`, id, m.alertID, m.service, m.stage)
			if err != nil {
				return delivery, err
			}
		}
	default:
		return delivery, err
	}

	delivery.AttemptID = uuid.New()
	delivery.Reference = strconv.FormatInt(number, 10) + nonce
	delivery.count = len(members)
	if !delivery.isBundle {
		delivery.single = members[0]
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO alert_notification_delivery_attempts (id, notification_id, provider_account_digest, recipient_digest)
		VALUES ($1,$2,$3,$4)`, delivery.AttemptID, id, responseDigest(msg.Dest.Type, account),
		responseDigest(delivery.AttemptID.String(), recipient))
	if err != nil {
		return alertDelivery{}, err
	}
	// A cycle may be cancelled as soon as an accepted response arrives. The
	// immutable notification still needs its outbox status and log link.
	_, err = tx.ExecContext(ctx, relatedAlertMessages+`
		UPDATE outgoing_messages m SET cycle_id = NULL FROM related r WHERE m.id = r.id
		  AND (r.id = $1 OR EXISTS (
		    SELECT FROM logical_alert_notification_members member
		    WHERE member.notification_id = $1 AND member.alert_id = m.alert_id
		      AND member.stage_entry_id = m.stage_entry_id
		  ))`, id)
	if err != nil {
		return alertDelivery{}, err
	}
	if err := tx.Commit(); err != nil {
		return alertDelivery{}, err
	}
	return delivery, nil
}

const selectNotificationMembers = `SELECT alert_id, service_id, stage_entry_id
	FROM logical_alert_notification_members WHERE notification_id = $1 ORDER BY alert_id`

func queryNotificationMembers(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]notificationMember, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var members []notificationMember
	for rows.Next() {
		var m notificationMember
		if err := rows.Scan(&m.alertID, &m.service, &m.stage); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, rows.Err()
}

func sameNotificationMembers(a, b []notificationMember) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func lockNotificationStages(ctx context.Context, tx *sql.Tx, ids []int64) error {
	_, err := tx.ExecContext(ctx, `
		SELECT alert_id FROM escalation_policy_state WHERE alert_id = ANY($1::bigint[])
		ORDER BY alert_id FOR UPDATE`, ids)
	return err
}

func lockNotificationRecipient(ctx context.Context, tx *sql.Tx, userID, cmID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `SELECT id FROM users WHERE id = $1 FOR SHARE`, userID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `SELECT id FROM user_contact_methods WHERE id = $1 FOR SHARE`, cmID)
	return err
}

func requeueNotificationMembers(ctx context.Context, tx *sql.Tx, msg *message.Message, members []notificationMember) error {
	for _, m := range members {
		_, err := tx.ExecContext(ctx, relatedAlertMessages+`
			INSERT INTO outgoing_messages (message_type, alert_id, service_id, escalation_policy_id,
				contact_method_id, user_id, stage_entry_id, membership_response_version, contact_response_version,
				notification_stage_path_id)
			SELECT src.message_type, src.alert_id, src.service_id, src.escalation_policy_id,
				src.contact_method_id, src.user_id, src.stage_entry_id, src.membership_response_version, src.contact_response_version,
				src.notification_stage_path_id
			FROM related r JOIN outgoing_messages src ON src.id = r.id
			WHERE r.alert_id = $2 AND src.stage_entry_id = $3
			  AND public.notification_stage_path_is_current(src.notification_stage_path_id)
			ORDER BY src.created_at, src.id LIMIT 1`, msg.ID, m.alertID, m.stage)
		if err != nil {
			return err
		}
	}
	// Commit the retirement and requeue together, including on a worker retry.
	_, err := tx.ExecContext(ctx, `UPDATE outgoing_messages SET last_status = 'failed', next_retry_at = NULL,
		last_status_at = now(), status_details = 'notification_members_changed' WHERE id = $1`, msg.ID)
	return err
}

// ConfirmDelivery binds one concrete Provider receipt to its admitted attempt.
// The API response and authenticated status callbacks can arrive in any order.
func (p *Engine) ConfirmDelivery(ctx context.Context, receipt notification.DeliveryReceipt) error {
	if receipt.AttemptID == uuid.Nil || receipt.ExternalID == "" || receipt.Route == "" || receipt.Recipient == "" {
		return notification.ErrResponseUnavailable
	}
	evidenceStatus := deliveryEvidenceStatus(receipt.State)
	if evidenceStatus == "" {
		return notification.ErrResponseUnavailable
	}
	tx, err := p.b.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var id, userID, cmID uuid.UUID
	err = tx.QueryRowContext(ctx, `
		SELECT n.id, n.user_id, n.contact_method_id
		FROM alert_notification_delivery_attempts d JOIN logical_alert_notifications n ON n.id = d.notification_id
		WHERE d.id = $1 AND n.provider = $2 AND d.provider_account_digest = $3 AND d.recipient_digest = $4`,
		receipt.AttemptID, receipt.Provider, responseDigest(receipt.Provider, receipt.Account),
		responseDigest(receipt.AttemptID.String(), receipt.Recipient)).Scan(&id, &userID, &cmID)
	if errors.Is(err, sql.ErrNoRows) {
		return notification.ErrResponseUnavailable
	}
	if err != nil {
		return err
	}
	// Receipts record evidence, not an Alert action. Protect members from
	// cascading deletion without locking the Service: duplicate ingress
	// holds the Service and needs KEY SHARE on the Alert to write its log.
	_, err = tx.ExecContext(ctx, `
		SELECT a.id FROM logical_alert_notification_members m
		JOIN alerts a ON a.id = m.alert_id
		WHERE m.notification_id = $1
		ORDER BY a.service_id, a.id FOR KEY SHARE OF a`, id)
	if err != nil {
		return err
	}
	if err := lockNotificationRecipient(ctx, tx, userID, cmID); err != nil {
		return err
	}
	var first sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT first_accepted_at FROM logical_alert_notifications WHERE id = $1 FOR UPDATE`, id).Scan(&first)
	if err != nil {
		return err
	}
	status := "failed"
	accepted := receipt.State.IsOK()
	if accepted {
		status = "accepted"
	}
	sid := responseDigest(receipt.ExternalID)
	route := responseDigest(receipt.AttemptID.String(), receipt.Route)
	var oldSID, oldRoute []byte
	err = tx.QueryRowContext(ctx, `SELECT provider_message_digest, route_digest
		FROM alert_notification_delivery_attempts WHERE id = $1 FOR UPDATE`, receipt.AttemptID).Scan(&oldSID, &oldRoute)
	if err != nil {
		return err
	}
	if len(oldSID) != 0 && (!bytes.Equal(oldSID, sid) || !bytes.Equal(oldRoute, route)) {
		return notification.ErrResponseUnavailable
	}
	_, err = tx.ExecContext(ctx, `UPDATE alert_notification_delivery_attempts
		SET provider_message_digest = $2, route_digest = $3,
		    confirmed_at = coalesce(confirmed_at, clock_timestamp()),
		    status = CASE WHEN status = 'accepted' THEN status ELSE $4 END
		WHERE id = $1`, receipt.AttemptID, sid, route, status)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO alert_notification_delivery_status_events (attempt_id, status)
		VALUES ($1, $2)
		ON CONFLICT (attempt_id, status) DO NOTHING`, receipt.AttemptID, evidenceStatus)
	if err != nil {
		return err
	}
	if accepted && !first.Valid {
		// Reload after the member locks. Concurrent Alert deletion can have
		// removed members while the receipt was waiting.
		members, err := queryNotificationMembers(ctx, tx, selectNotificationMembers, id)
		if err != nil {
			return err
		}
		ids := make([]int, len(members))
		for i, m := range members {
			ids[i] = int(m.alertID)
		}
		if err := p.cfg.AlertLogStore.LogNotificationDelivery(permission.SystemContext(ctx, "NotificationDelivery"), tx, ids, userID, receipt.Provider, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE logical_alert_notifications SET first_accepted_at = clock_timestamp() WHERE id = $1`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func deliveryEvidenceStatus(state notification.State) gadb.EnumOutgoingMessagesStatus {
	switch state {
	case notification.StateSending:
		return gadb.EnumOutgoingMessagesStatusQueuedRemotely
	case notification.StateSent:
		return gadb.EnumOutgoingMessagesStatusSent
	case notification.StateDelivered:
		return gadb.EnumOutgoingMessagesStatusDelivered
	case notification.StateRead:
		return gadb.EnumOutgoingMessagesStatusRead
	case notification.StateFailedTemp, notification.StateFailedPerm:
		return gadb.EnumOutgoingMessagesStatusFailed
	default:
		return ""
	}
}

func (p *Engine) pollMessageStatus(ctx context.Context, id notification.ProviderMessageID) (*notification.Status, error) {
	result, err := p.cfg.NotificationManager.MessageStatus(ctx, id)
	if err != nil || result == nil {
		return result, err
	}
	if id.ProviderName != twilio.DestTypeTwilioSMS && id.ProviderName != twilio.DestTypeTwilioVoice {
		return result, nil
	}
	status := deliveryEvidenceStatus(result.State)
	if status == "" {
		return result, nil
	}
	// Polling requires an already-bound Provider/message identity. Lock the
	// attempt before insertion so racing final-member cleanup cannot leave
	// orphaned evidence or make a missing attempt into a failed receipt.
	_, err = p.b.db.ExecContext(ctx, `
		INSERT INTO alert_notification_delivery_status_events (attempt_id, status)
		SELECT d.id, $4 FROM alert_notification_delivery_attempts d
		JOIN logical_alert_notifications n ON n.id = d.notification_id
		WHERE n.provider = $1 AND d.provider_account_digest = $2 AND d.provider_message_digest = $3
		FOR KEY SHARE OF d
		ON CONFLICT (attempt_id, status) DO NOTHING`, id.ProviderName,
		responseDigest(id.ProviderName, config.FromContext(ctx).Twilio.AccountSID),
		responseDigest(id.ExternalID), status)
	if err != nil {
		return nil, fmt.Errorf("persist polled notification status: %w", err)
	}
	return result, nil
}

func (p *Engine) allowLateMultiAck(ctx context.Context, msg *message.Message) (bool, error) {
	if msg.Type != notification.MessageTypeAlert || msg.ResponseFrozen {
		return false, nil
	}
	var allowed bool
	err := p.b.db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT FROM outgoing_messages m
			JOIN notification_policy_cycles cy ON cy.id = m.cycle_id AND cy.alert_id = m.alert_id
			JOIN alerts a ON a.id = m.alert_id AND a.status <> 'closed'
			JOIN users u ON u.id = cy.user_id AND u.membership_response_version = m.membership_response_version
			JOIN user_contact_methods cm ON cm.id = m.contact_method_id AND cm.user_id = u.id
				AND cm.contact_response_version = m.contact_response_version AND NOT cm.pending AND NOT cm.disabled
			WHERE m.id = $1 AND cy.multi_ack
		)`, msg.ID).Scan(&allowed)
	return allowed, err
}
