package graphqlapp

import (
	"context"
	"database/sql"
	"errors"

	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/validation/validate"
)

func (q *Query) AlertNotificationEvidence(ctx context.Context, messageID string) (*graphql2.AlertNotificationEvidence, error) {
	if err := authorizeMessageDiagnostics(ctx); err != nil {
		return nil, err
	}
	id, err := validate.ParseUUID("MessageID", messageID)
	if err != nil {
		return nil, err
	}
	tx, err := q.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	evidence := &graphql2.AlertNotificationEvidence{}
	err = tx.QueryRowContext(ctx, `SELECT original_member_count FROM logical_alert_notifications WHERE id = $1`, id).
		Scan(&evidence.OriginalMemberCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	memberRows, err := tx.QueryContext(ctx, `
		SELECT alert_id, service_id FROM logical_alert_notification_members
		WHERE notification_id = $1 ORDER BY alert_id`, id)
	if err != nil {
		return nil, err
	}
	for memberRows.Next() {
		var member graphql2.AlertNotificationMember
		if err := memberRows.Scan(&member.AlertID, &member.ServiceID); err != nil {
			_ = memberRows.Close()
			return nil, err
		}
		evidence.Members = append(evidence.Members, member)
	}
	err = memberRows.Err()
	_ = memberRows.Close()
	if err != nil {
		return nil, err
	}

	attemptRows, err := tx.QueryContext(ctx, `
		SELECT id, started_at, confirmed_at, status FROM alert_notification_delivery_attempts
		WHERE notification_id = $1 ORDER BY started_at, id`, id)
	if err != nil {
		return nil, err
	}
	for attemptRows.Next() {
		var attempt graphql2.AlertNotificationDeliveryAttempt
		if err := attemptRows.Scan(&attempt.ID, &attempt.StartedAt, &attempt.ConfirmedAt, &attempt.State); err != nil {
			_ = attemptRows.Close()
			return nil, err
		}
		evidence.DeliveryAttempts = append(evidence.DeliveryAttempts, attempt)
	}
	err = attemptRows.Err()
	_ = attemptRows.Close()
	if err != nil {
		return nil, err
	}

	responseRows, err := tx.QueryContext(ctx, `
		SELECT alert_id, attempt_id, action, outcome, applied_at FROM alert_notification_response_results
		WHERE notification_id = $1 ORDER BY applied_at, alert_id, action`, id)
	if err != nil {
		return nil, err
	}
	defer responseRows.Close()
	for responseRows.Next() {
		var result graphql2.AlertNotificationResponse
		if err := responseRows.Scan(&result.AlertID, &result.DeliveryAttemptID, &result.Action, &result.Outcome, &result.RecordedAt); err != nil {
			return nil, err
		}
		evidence.Responses = append(evidence.Responses, result)
	}
	if err := responseRows.Err(); err != nil {
		return nil, err
	}
	return evidence, tx.Commit()
}
