package escalationmanager

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/target/goalert/engine/schedulemanager"
	"github.com/target/goalert/organization"
)

func (db *DB) recoverNotificationRecipients(ctx context.Context) error {
	tx, err := db.lock.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `
		SELECT es.alert_id, es.stage_entry_id, s.id, es.escalation_policy_step_id,
		       s.organization_id, step.multi_ack
		FROM escalation_policy_state es
		JOIN alerts a ON a.id = es.alert_id AND a.service_id = es.service_id
		JOIN services s ON s.id = a.service_id AND s.escalation_policy_id = es.escalation_policy_id
		JOIN escalation_policies ep ON ep.id = es.escalation_policy_id AND ep.organization_id = s.organization_id
		JOIN escalation_policy_steps step ON step.id = es.escalation_policy_step_id AND step.escalation_policy_id = ep.id
		WHERE es.response_recheck_at <= now() AND es.stage_entry_id IS NOT NULL
		  AND a.status = 'triggered' AND s.maintenance_expires_at IS NULL
		ORDER BY es.response_recheck_at, es.alert_id
		LIMIT 100 FOR UPDATE OF s, a, es SKIP LOCKED`)
	if err != nil {
		return err
	}
	type stage struct {
		alertID  int64
		entry    uuid.UUID
		service  uuid.UUID
		step     uuid.UUID
		org      uuid.UUID
		multiAck bool
	}
	var due []stage
	for rows.Next() {
		var item stage
		if err := rows.Scan(&item.alertID, &item.entry, &item.service, &item.step, &item.org, &item.multiAck); err != nil {
			_ = rows.Close()
			return err
		}
		due = append(due, item)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}

	rosterCache := make(map[uuid.UUID]json.RawMessage)
	for _, item := range due {
		if _, err := tx.ExecContext(ctx, `UPDATE escalation_policy_state SET response_recheck_at = now() + interval '1 minute'
			WHERE alert_id = $1 AND stage_entry_id = $2`, item.alertID, item.entry); err != nil {
			return err
		}
		// A normal shift alone cannot cause a resend. Check the membership
		// versions and usable routes of the originally selected recipients.
		var needed int
		err := tx.QueryRowContext(ctx, `
			WITH planned AS (
				SELECT p.user_id, bool_or(p.initial) AS initial,
				       bool_or(u.id IS NOT NULL AND affiliation.id IS NOT NULL
				        AND EXISTS (
				            SELECT FROM user_notification_rules r
				            JOIN user_contact_methods cm ON cm.id = r.contact_method_id AND cm.user_id = r.user_id
				            WHERE r.user_id = p.user_id AND NOT cm.disabled
				              AND (NOT cm.pending OR cm.dest->>'Type' NOT IN ('builtin-twilio-sms', 'builtin-twilio-voice'))
				        )) AS healthy
				FROM notification_stage_recipients p
				LEFT JOIN users u ON u.id = p.user_id AND u.membership_response_version = p.membership_response_version
				LEFT JOIN (`+organization.CurrentUserOrganizationsQuery+`) affiliation
				     ON affiliation.id = u.id AND affiliation.effective_organization_id = $3
				WHERE p.alert_id = $1 AND p.stage_entry_id = $2
				GROUP BY p.user_id
			)
			SELECT greatest(0, greatest(1, count(*) FILTER (WHERE initial))
				- count(*) FILTER (WHERE healthy)) FROM planned`,
			item.alertID, item.entry, item.org).Scan(&needed)
		if err != nil {
			return fmt.Errorf("check stage recipient membership: %w", err)
		}
		if needed == 0 {
			if err := recordStagePaths(ctx, tx, []int64{item.alertID}, false); err != nil {
				return err
			}
			continue
		}

		roster, ok := rosterCache[item.service]
		if !ok {
			roster, err = schedulemanager.ResolveEscalationScheduleRosters(ctx, tx,
				schedulemanager.EscalationRosterScope{ServiceID: uuid.NullUUID{UUID: item.service, Valid: true}})
			if err != nil {
				return err
			}
			rosterCache[item.service] = roster
		}
		_, err = tx.ExecContext(ctx, `
			WITH candidates AS (
			    SELECT u.id AS user_id, u.membership_response_version
			    FROM (`+organization.CurrentEscalationStepStaffingQuery+`) staffing
			    JOIN users u ON u.id = staffing.user_id
			    WHERE staffing.step_id = $2
			    AND NOT EXISTS (SELECT FROM notification_stage_recipients p
			                    WHERE p.alert_id = $3 AND p.stage_entry_id = $4 AND p.user_id = u.id
			                      AND p.membership_response_version = u.membership_response_version)
			    AND EXISTS (SELECT FROM user_notification_rules r
			                JOIN user_contact_methods cm ON cm.id = r.contact_method_id AND cm.user_id = r.user_id
			                WHERE r.user_id = u.id AND NOT cm.disabled
			                  AND (NOT cm.pending OR cm.dest->>'Type' NOT IN ('builtin-twilio-sms', 'builtin-twilio-voice')))
			    ORDER BY u.id LIMIT $6
			), planned AS (
			    INSERT INTO notification_stage_recipients (alert_id, stage_entry_id, user_id, membership_response_version, initial)
			    SELECT $3, $4, user_id, membership_response_version, false FROM candidates
			    ON CONFLICT DO NOTHING RETURNING *
			)
			INSERT INTO notification_policy_cycles (alert_id, stage_entry_id, user_id, membership_response_version, multi_ack, started_at)
			SELECT p.alert_id, p.stage_entry_id, p.user_id, p.membership_response_version, $5, es.last_escalation
			FROM planned p JOIN escalation_policy_state es ON es.alert_id = p.alert_id AND es.stage_entry_id = p.stage_entry_id`,
			roster, item.step, item.alertID, item.entry, item.multiAck, needed)
		if err != nil {
			return fmt.Errorf("schedule replacement stage recipients: %w", err)
		}
		if err := recordStagePaths(ctx, tx, []int64{item.alertID}, false); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// recordStagePaths keeps the delay and contact generation of each configured
// route. A replacement generation earns its own scheduled intent. Existing
// routes keep their original watermark even when another route changes.
func recordStagePaths(ctx context.Context, tx *sql.Tx, ids []int64, entered bool) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO notification_stage_paths (alert_id, stage_entry_id, cycle_id, rule_id, user_id,
		    membership_response_version, contact_method_id, contact_response_version, delay_minutes, due_at)
		SELECT es.alert_id, es.stage_entry_id, cy.id, rule.id, u.id, u.membership_response_version,
		       cm.id, cm.contact_response_version, rule.delay_minutes, timing.due_at
		FROM escalation_policy_state es
		JOIN notification_policy_cycles cy ON cy.alert_id = es.alert_id AND cy.stage_entry_id = es.stage_entry_id
		JOIN users u ON u.id = cy.user_id AND u.membership_response_version = cy.membership_response_version
		JOIN user_notification_rules rule ON rule.user_id = u.id
		JOIN user_contact_methods cm ON cm.id = rule.contact_method_id AND cm.user_id = u.id
		CROSS JOIN LATERAL (SELECT cy.started_at + make_interval(mins => rule.delay_minutes) AS due_at) timing
		WHERE es.alert_id = ANY($1::bigint[]) AND (
		    $2::boolean OR cy.last_tick IS NULL OR timing.due_at > cy.last_tick
		    OR NOT EXISTS (SELECT FROM notification_stage_paths old WHERE old.cycle_id = cy.id)
		    OR EXISTS (
		        SELECT FROM notification_stage_paths old
		        LEFT JOIN user_notification_rules old_rule ON old_rule.id = old.rule_id
		        LEFT JOIN user_contact_methods old_cm ON old_cm.id = old.contact_method_id
		        WHERE old.cycle_id = cy.id AND
		          (old_rule.id IS NULL OR old_rule.contact_method_id <> old.contact_method_id
		            OR old_rule.delay_minutes <> old.delay_minutes OR old_cm.id IS NULL
		            OR old_cm.contact_response_version <> old.contact_response_version)
		    )
		)
		ON CONFLICT DO NOTHING`, ids, entered)
	if err != nil {
		return fmt.Errorf("persist stage notification paths: %w", err)
	}
	return nil
}
