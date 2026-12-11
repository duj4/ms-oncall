package engine

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
)

type notificationAuthority struct {
	id, org, user, cm        uuid.UUID
	memberVersion, cmVersion uuid.UUID
	bundle                   bool
}

func (p *Engine) Receive(ctx context.Context, request notification.Response) (notification.ResponseOutcome, error) {
	var outcome notification.ResponseOutcome
	action := ""
	switch request.Action {
	case notification.ResultAcknowledge:
		action = "acknowledge"
	case notification.ResultResolve:
		action = "close"
	case notification.ResultEscalate:
		action = "escalate"
	default:
		return outcome, notification.ErrResponseUnavailable
	}
	if request.Account == "" || request.Provider == "" || request.Route == "" || request.Recipient == "" {
		return outcome, notification.ErrResponseUnavailable
	}

	tx, err := p.b.db.BeginTx(ctx, nil)
	if err != nil {
		return outcome, err
	}
	defer func() { _ = tx.Rollback() }()
	authority, attempt, err := findNotificationAttempt(ctx, tx, request)
	if err != nil {
		return outcome, err
	}
	if authority.bundle && action == "escalate" {
		return outcome, notification.ErrResponseUnavailable
	}

	members, err := queryNotificationMembers(ctx, tx, selectNotificationMembers, authority.id)
	if err != nil {
		return outcome, err
	}
	ids := make([]int64, len(members))
	for i, target := range members {
		ids[i] = target.alertID
	}
	if err := gadb.New(tx).Alert_LockManyAlertServices(ctx, ids); err != nil {
		return outcome, err
	}
	if err := lockNotificationStages(ctx, tx, ids); err != nil {
		return outcome, err
	}
	if err := lockNotificationRecipient(ctx, tx, authority.user, authority.cm); err != nil {
		return outcome, err
	}

	// Serialize results from distinct delivery attempts of the same logical
	// notification. Re-read members after concurrent deletions have settled.
	err = tx.QueryRowContext(ctx, `
		SELECT original_member_count FROM logical_alert_notifications WHERE id = $1 FOR UPDATE`,
		authority.id).Scan(&outcome.Total)
	if errors.Is(err, sql.ErrNoRows) {
		return outcome, notification.ErrResponseUnavailable
	}
	if err != nil {
		return outcome, err
	}
	members, err = queryNotificationMembers(ctx, tx, selectNotificationMembers, authority.id)
	if err != nil {
		return outcome, err
	}

	var recipientValid bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT FROM user_contact_methods cm
			JOIN users u ON u.id = cm.user_id
			JOIN (`+organization.CurrentUserOrganizationsQuery+`) affiliation ON affiliation.id = u.id
			WHERE cm.id = $1 AND u.id = $2 AND affiliation.effective_organization_id = $3
			  AND u.membership_response_version = $4 AND cm.contact_response_version = $5
			  AND NOT cm.disabled AND NOT cm.pending
		)`, authority.cm, authority.user, authority.org, authority.memberVersion, authority.cmVersion).Scan(&recipientValid)
	if err != nil {
		return outcome, err
	}
	if !recipientValid {
		return outcome, notification.ErrResponseUnavailable
	}

	actorCtx := permission.UserSourceContext(ctx, authority.user.String(), permission.RoleUser, &permission.SourceInfo{
		Type: permission.SourceTypeNotificationCallback, ID: authority.id.String(),
	})
	actorCtx = alertlog.WithResponseProvider(actorCtx, request.Provider)
	correlation := productaudit.CorrelationFor(ctx)
	for _, member := range members {
		result, err := p.applyNotificationMember(actorCtx, tx, authority, attempt, member, action, request, correlation)
		if err != nil {
			return outcome, err
		}
		if result == "applied" {
			outcome.Applied++
		}
	}
	if err := tx.Commit(); err != nil {
		// Read back the one action on this exact notification. A failed
		// reconciliation leaves the same response safe for a later replay.
		verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		var recorded, applied int
		verifyErr := p.b.db.QueryRowContext(verifyCtx, `
			SELECT count(*), count(*) FILTER (WHERE outcome = 'applied')
			FROM alert_notification_response_results
			WHERE notification_id = $1 AND action = $2`, authority.id, action).Scan(&recorded, &applied)
		if verifyErr != nil || recorded != len(members) || applied != outcome.Applied {
			return notification.ResponseOutcome{}, productaudit.ErrCommitUnknown
		}
	}
	return outcome, nil
}

func findNotificationAttempt(ctx context.Context, tx *sql.Tx, request notification.Response) (notificationAuthority, uuid.UUID, error) {
	var authority notificationAuthority
	var number int64
	account := responseDigest(request.Provider, request.Account)
	var externalID []byte
	switch {
	case request.AttemptID != uuid.Nil && request.ExternalID != "" && request.Reference == "":
		externalID = responseDigest(request.ExternalID)
	case request.AttemptID == uuid.Nil && request.ExternalID == "" && len(request.Reference) > 10:
		i := len(request.Reference) - 10
		parsed, err := strconv.ParseInt(request.Reference[:i], 10, 64)
		if err != nil || parsed <= 0 || request.Reference[:i] != strconv.FormatInt(parsed, 10) {
			return authority, uuid.Nil, notification.ErrResponseUnavailable
		}
		number = parsed
	default:
		return authority, uuid.Nil, notification.ErrResponseUnavailable
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT n.id, n.organization_id, n.user_id, n.contact_method_id, n.membership_response_version,
		       n.contact_response_version, n.is_bundle, n.reply_nonce, d.id, d.recipient_digest, d.route_digest
		FROM logical_alert_notifications n
		JOIN alert_notification_delivery_attempts d ON d.notification_id = n.id
		WHERE n.provider = $1 AND d.provider_account_digest = $2 AND d.status = 'accepted'
		  AND (($3 > 0 AND n.reply_number = $3) OR ($3 = 0 AND d.id = $4 AND d.provider_message_digest = $5))
		ORDER BY d.started_at DESC, d.id`, request.Provider, account, number, request.AttemptID, externalID)
	if err != nil {
		return authority, uuid.Nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var attempt uuid.UUID
		var nonce string
		var recipient, route []byte
		err := rows.Scan(&authority.id, &authority.org, &authority.user, &authority.cm, &authority.memberVersion,
			&authority.cmVersion, &authority.bundle, &nonce, &attempt, &recipient, &route)
		if err != nil {
			return authority, uuid.Nil, err
		}
		if number > 0 && subtle.ConstantTimeCompare([]byte(nonce), []byte(request.Reference[len(request.Reference)-10:])) == 0 {
			break
		}
		if bytes.Equal(recipient, responseDigest(attempt.String(), request.Recipient)) &&
			bytes.Equal(route, responseDigest(attempt.String(), request.Route)) {
			return authority, attempt, nil
		}
	}
	if err := rows.Err(); err != nil {
		return authority, uuid.Nil, err
	}
	return authority, uuid.Nil, notification.ErrResponseUnavailable
}

func (p *Engine) applyNotificationMember(ctx context.Context, tx *sql.Tx, authority notificationAuthority, attempt uuid.UUID,
	member notificationMember, action string, request notification.Response, correlation productaudit.Correlation,
) (string, error) {
	var result string
	err := tx.QueryRowContext(ctx, `
		SELECT outcome FROM alert_notification_response_results
		WHERE notification_id = $1 AND alert_id = $2 AND action = $3`,
		authority.id, member.alertID, action).Scan(&result)
	if !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}

	var status alert.Status
	var multiAck, maintenance bool
	err = tx.QueryRowContext(ctx, `
		SELECT a.status, step.multi_ack, s.maintenance_expires_at IS NOT NULL
		FROM alerts a JOIN services s ON s.id = a.service_id
		JOIN escalation_policy_state es ON es.alert_id = a.id AND es.service_id = s.id
		JOIN escalation_policies ep ON ep.id = s.escalation_policy_id AND ep.id = es.escalation_policy_id
		JOIN escalation_policy_steps step ON step.id = es.escalation_policy_step_id
			AND step.escalation_policy_id = ep.id
		WHERE a.id = $1 AND s.id = $2 AND es.stage_entry_id = $3
		  AND s.organization_id = $4 AND ep.organization_id = s.organization_id`,
		member.alertID, member.service, member.stage, authority.org).Scan(&status, &multiAck, &maintenance)
	switch {
	case errors.Is(err, sql.ErrNoRows) || err == nil && status == alert.StatusClosed:
		result = "ineligible"
	case err != nil:
		return "", err
	default:
		result = "no_change"
		id := int(member.alertID)
		switch action {
		case "acknowledge":
			if status == alert.StatusTriggered || multiAck && !authority.bundle {
				err = p.a.UpdateStatusTx(ctx, tx, id, alert.StatusActive)
				result = "applied"
			}
		case "close":
			err = p.a.UpdateStatusTx(ctx, tx, id, alert.StatusClosed)
			result = "applied"
		case "escalate":
			if !maintenance {
				var applied bool
				applied, err = p.a.RequestNotificationEscalationTx(ctx, tx, id)
				if applied {
					result = "applied"
				}
			}
		}
		if err != nil {
			return "", err
		}
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO alert_notification_response_results (notification_id, alert_id, action, attempt_id, outcome)
		VALUES ($1,$2,$3,$4,$5)`, authority.id, member.alertID, action, attempt, result)
	if err != nil {
		return "", err
	}
	if result == "applied" {
		err = productaudit.Append(ctx, tx, productaudit.Event{
			Operation: "notification_response.apply", Correlation: correlation,
			Actor: productaudit.Actor{
				Kind: "machine", ID: uuid.NewSHA1(uuid.NameSpaceOID, responseDigest(request.Provider, request.Account)),
				Source: "authenticated_notification_provider", Role: "notification_provider", OrganizationRole: "unknown",
			},
			Target: productaudit.Target{
				SequenceID: member.alertID, ParentID: member.service, OrganizationID: authority.org, OwnerID: authority.user,
			},
			Outcome: "committed", Reason: "applied",
		})
	}
	return result, err
}
