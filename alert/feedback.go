package alert

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

// Feedback is the shared noise classification of an Alert.
type Feedback struct {
	ID          int
	NoiseReason string
}

func (s *Store) UpdateManyAlertFeedback(ctx context.Context, reason string, ids []int) ([]int, error) {
	return s.UpdateManyAlertFeedbackScoped(ctx, reason, ids, nil)
}

func (s *Store) UpdateManyAlertFeedbackScoped(ctx context.Context, reason string, ids []int, org *uuid.UUID) ([]int, error) {
	return s.updateFeedback(ctx, reason, ids, org, false)
}

func (s *Store) UpdateManyAlertFeedbackGlobal(ctx context.Context, reason string, ids []int) ([]int, error) {
	if err := requireGlobalAlertAuthority(ctx); err != nil {
		return nil, err
	}
	return s.updateFeedback(ctx, reason, ids, nil, true)
}

func (s *Store) UpdateFeedback(ctx context.Context, feedback *Feedback) error {
	return s.UpdateFeedbackScoped(ctx, feedback, nil)
}

func (s *Store) UpdateFeedbackScoped(ctx context.Context, feedback *Feedback, org *uuid.UUID) error {
	_, err := s.UpdateManyAlertFeedbackScoped(ctx, feedback.NoiseReason, []int{feedback.ID}, org)
	return err
}

func (s *Store) updateFeedback(ctx context.Context, reason string, ids []int, org *uuid.UUID, global bool) (_ []int, resultErr error) {
	if err := permission.LimitCheckAny(ctx, permission.User); err != nil {
		return nil, err
	}
	ec, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return nil, err
	}
	if !global {
		home, valid := ec.EffectiveOrganizationID()
		if !valid || (org != nil && *org != home) {
			return nil, permission.NewAccessDenied("Feedback requires the current Organization")
		}
		org = &home
	}
	actor := productaudit.BusinessActor(ctx)
	if actor.ID == uuid.Nil || (actor.Kind != "human" && actor.RepresentedHumanID == uuid.Nil) {
		return nil, permission.NewAccessDenied("current Human or Personal Key authority is required")
	}

	correlation := productaudit.CorrelationFor(ctx)
	attempt := productaudit.NewAttempt(ctx, s.db, productaudit.Event{
		Operation: productaudit.AlertFeedbackUpdate, Actor: actor, Correlation: correlation,
	})
	tx, err := attempt.Begin()
	defer func() { resultErr = attempt.Finish(resultErr) }()
	if err != nil {
		return nil, err
	}
	if err := validate.Many(
		validate.Range("AlertIDs", len(ids), 1, maxBatch),
		validate.Text("NoiseReason", reason, 0, 255),
	); err != nil {
		return nil, err
	}

	seen := make(map[int]struct{}, len(ids))
	targets := make([]int64, len(ids))
	for i, id := range ids {
		if _, duplicate := seen[id]; duplicate {
			return nil, validation.NewFieldError("AlertIDs", "contains a duplicate Alert")
		}
		seen[id] = struct{}{}
		targets[i] = int64(id)
	}
	scoped, err := scopedAlertIDs(ctx, tx, targets, org, global)
	if err != nil {
		return nil, err
	}
	if len(scoped) != len(targets) {
		return nil, sql.ErrNoRows
	}
	if err := gadb.New(tx).Alert_LockManyAlertServices(ctx, scoped); err != nil {
		return nil, err
	}

	for _, id := range scoped {
		var serviceID, organizationID uuid.UUID
		err := tx.QueryRowContext(ctx, `
			SELECT s.id, s.organization_id FROM alerts a
			JOIN services s ON s.id = a.service_id
			JOIN normal_organizations n ON n.organization_id = s.organization_id
			WHERE a.id = $1 AND ($2::uuid IS NULL OR s.organization_id = $2)`, id, org).Scan(&serviceID, &organizationID)
		if err != nil {
			return nil, err
		}
		var changed sql.Result
		if reason == "" {
			changed, err = tx.ExecContext(ctx, `DELETE FROM alert_feedback WHERE alert_id = $1 AND noise_reason <> ''`, id)
		} else {
			changed, err = tx.ExecContext(ctx, `
				INSERT INTO alert_feedback (alert_id, noise_reason) VALUES ($1, $2)
				ON CONFLICT (alert_id) DO UPDATE SET noise_reason = EXCLUDED.noise_reason
				WHERE alert_feedback.noise_reason IS DISTINCT FROM EXCLUDED.noise_reason`, id, reason)
		}
		if err != nil {
			return nil, err
		}
		n, err := changed.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n > 0 {
			err = productaudit.Committed(ctx, tx, productaudit.AlertFeedbackUpdate, correlation, productaudit.Target{
				SequenceID: id, ParentID: serviceID, OrganizationID: organizationID,
			})
			if err != nil {
				return nil, err
			}
		}
	}
	if err := attempt.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}
