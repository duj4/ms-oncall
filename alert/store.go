package alert

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/util"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"

	"github.com/pkg/errors"
)

const maxBatch = 500

type Store struct {
	db    *sql.DB
	logDB *alertlog.Store

	insert       *sql.Stmt
	update       *sql.Stmt
	logs         *sql.Stmt
	findMany     *sql.Stmt
	getServiceID *sql.Stmt

	createUpdNew   *sql.Stmt
	createUpdAck   *sql.Stmt
	createUpdClose *sql.Stmt

	updateByStatusAndService *sql.Stmt
	updateByIDAndStatus      *sql.Stmt
	selectActiveMultiAck     *sql.Stmt

	escalate *sql.Stmt
	epState  *sql.Stmt
	svcInfo  *sql.Stmt
}

// A Trigger signals that an alert needs to be processed
type Trigger interface {
	TriggerAlert(int)
}

func NewStore(ctx context.Context, db *sql.DB, logDB *alertlog.Store) (*Store, error) {
	prep := &util.Prepare{DB: db, Ctx: ctx}

	p := prep.P

	return &Store{
		db:    db,
		logDB: logDB,

		insert: p(`
			INSERT INTO alerts (summary, details, service_id, source, status, dedup_key) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at
		`),
		update: p("UPDATE alerts SET status = $2 WHERE id = $1"),
		logs:   p("SELECT timestamp, event, message FROM alert_logs WHERE alert_id = $1"),

		findMany: p(`
			SELECT
				a.id,
				a.summary,
				a.details,
				a.service_id,
				a.source,
				a.status,
				created_at,
				a.dedup_key
			FROM alerts a
			WHERE a.id = ANY ($1)
				AND (NOT $3::boolean OR EXISTS (
					SELECT FROM services s JOIN normal_organizations n ON n.organization_id = s.organization_id
					WHERE s.id = a.service_id
				))
				AND ($2::uuid IS NULL OR EXISTS (
					SELECT 1 FROM services svc WHERE svc.id = a.service_id AND svc.organization_id = $2
				))
		`),
		createUpdNew: p(`
			WITH existing as (
				SELECT id, summary, details, status, source, created_at, false
				FROM alerts
				WHERE service_id = $3 AND dedup_key = $5
			), to_insert as (
				SELECT 1
				EXCEPT
				SELECT 1
				FROM existing
			), inserted as (
				INSERT INTO alerts (
					summary, details, service_id, source, dedup_key
				)
				SELECT $1, $2, $3, $4, $5
				FROM to_insert
				RETURNING id, summary, details, status, source, created_at, true
			)
			SELECT * FROM existing
			UNION
			SELECT * FROM inserted
		`),
		createUpdAck: p(`
			UPDATE alerts a
			SET status = 'active'
			FROM alerts old
			WHERE
				old.id = a.id AND
				a.service_id = $1 AND
				a.dedup_key = $2 AND
				a.status != 'closed'
			RETURNING a.id, a.summary, a.details, old.status, a.created_at
		`),
		createUpdClose: p(`
			UPDATE alerts a
			SET status = 'closed'
			WHERE
				service_id = $1 and
				dedup_key = $2 and
				status != 'closed'
			RETURNING id, summary, details, created_at
		`),

		getServiceID: p("SELECT service_id FROM alerts WHERE id = $1"),
		updateByStatusAndService: p(`
			UPDATE
				alerts
			SET
				status = $2
			WHERE
				service_id = $1
			AND (
				$2 > status
			) returning id
		`),
		updateByIDAndStatus: p(`			
			UPDATE alerts
			SET	status = $1
			WHERE
				id = ANY ($2) AND 
				($1 > status)
			RETURNING id
		`),

		selectActiveMultiAck: p(`
			SELECT a.id FROM alerts a
			WHERE a.id = ANY($1::bigint[]) AND a.status = 'active'
				AND NOT (a.id = ANY(COALESCE($2::bigint[], '{}'::bigint[])))
				AND EXISTS (
					SELECT 1 FROM escalation_policy_state state
					JOIN escalation_policy_steps step ON step.id = state.escalation_policy_step_id
					WHERE state.alert_id = a.id AND step.multi_ack
				)
		`),
		escalate: p(`
			UPDATE escalation_policy_state state
			SET force_escalation = true
			FROM alerts as a, services as svc
			WHERE
				state.alert_id = ANY($1) AND
				state.force_escalation = false AND
				a.id = state.alert_id AND
				svc.id = a.service_id AND
				svc.maintenance_expires_at ISNULL
			RETURNING state.alert_id
		`),

		epState: p(`
			SELECT alert_id, last_escalation, loop_count, escalation_policy_step_number 
			FROM escalation_policy_state
			WHERE alert_id = ANY ($1)
		`),

		svcInfo: p(`
			SELECT
				name,
				(SELECT count(*) FROM alerts WHERE service_id = $1 AND status = 'triggered')
			FROM services
			WHERE id = $1
		`),
	}, prep.Err
}

// EventAlertEscalated is sent when an alert is escalated.
type EventAlertEscalated struct {
	AlertID int64
}

// ServiceInfo will return the name of the given service ID as well as the current number
// of unacknowledged alerts.
func (s *Store) ServiceInfo(ctx context.Context, serviceID string) (string, int, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return "", 0, err
	}

	err = validate.UUID("ServiceID", serviceID)
	if err != nil {
		return "", 0, err
	}

	var name string
	var count int
	err = s.svcInfo.QueryRowContext(ctx, serviceID).Scan(&name, &count)
	if err != nil {
		return "", 0, err
	}

	return name, count, nil
}

func (s *Store) EPID(ctx context.Context, alertID int) (string, error) {
	err := permission.LimitCheckAny(ctx, permission.System)
	if err != nil {
		return "", err
	}

	epID, err := gadb.New(s.db).Alert_GetEscalationPolicyID(ctx, int64(alertID))
	if err != nil {
		return "", err
	}
	return epID.String(), nil
}

func (s *Store) canTouchAlert(ctx context.Context, alertID int) error {
	checks := []permission.Checker{
		permission.System,
		permission.Admin,
		permission.User,
	}
	if permission.Service(ctx) {
		var serviceID string
		err := s.getServiceID.QueryRowContext(ctx, alertID).Scan(&serviceID)
		if err != nil {
			return err
		}
		checks = append(checks, permission.MatchService(serviceID))
	}

	return permission.LimitCheckAny(ctx, checks...)
}

// EscalateAsOf will request escalation for the given alert ID as-of the given time.
//
// An error will be returned if the alert is already closed, if the service is
// in maintenance mode, there are no steps on the escalation policy, or if the
// alert has already been escalated since the given time.
func (s *Store) EscalateAsOf(ctx context.Context, id int, t time.Time) (resultErr error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.User)
	if err != nil {
		return err
	}

	op := alertlog.ProductOperationFromContext(ctx)
	ctx, attempt := s.productAttempt(ctx, op)
	defer func() { resultErr = attempt.Finish(resultErr) }()
	tx, err := attempt.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}

	lck, err := gadb.New(tx).Alert_LockOneAlertService(ctx, int64(id))
	if errors.Is(err, sql.ErrNoRows) {
		return validation.NewGenericError("alert not found")
	}
	if err != nil {
		return fmt.Errorf("lock alert: %w", err)
	}
	if lck.Status == gadb.EnumAlertStatusClosed {
		return logError{isAlreadyClosed: true, alertID: id, _type: alertlog.TypeClosed, logDB: s.logDB}
	}
	if lck.IsMaintMode {
		return validation.NewGenericError("service is in maintenance mode")
	}

	if t.IsZero() {
		t, err = gadb.New(tx).Now(ctx)
		if err != nil {
			return fmt.Errorf("get current time: %w", err)
		}
	}

	ok, err := gadb.New(tx).Alert_RequestAlertEscalationByTime(ctx, gadb.Alert_RequestAlertEscalationByTimeParams{
		AlertID: int64(id),
		Column2: t,
	})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("request escalation: %w", err)
	}

	if !ok {
		var pending bool
		err = tx.QueryRowContext(ctx, `SELECT force_escalation FROM escalation_policy_state WHERE alert_id = $1`, id).Scan(&pending)
		if errors.Is(err, sql.ErrNoRows) {
			return validation.NewGenericError("alert escalation policy is empty")
		}
		if err != nil {
			return fmt.Errorf("check ep state: %w", err)
		}
		if pending {
			return attempt.Commit()
		}
		return validation.NewGenericError("alert has already escalated")
	}

	err = s.logDB.LogTx(ctx, tx, id, alertlog.TypeEscalationRequest, nil)
	if err != nil {
		return productaudit.ErrUnavailable
	}

	err = attempt.Commit()
	if err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}

	return nil
}

// RequestNotificationEscalationTx assumes the caller holds the current
// Service, Alert, and Stage locks and has verified its response authority.
func (s *Store) RequestNotificationEscalationTx(ctx context.Context, tx *sql.Tx, alertID int) (bool, error) {
	result, err := tx.ExecContext(ctx, `
		UPDATE escalation_policy_state SET force_escalation = true
		WHERE alert_id = $1 AND NOT force_escalation`, alertID)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	return true, s.logDB.LogTx(ctx, tx, alertID, alertlog.TypeEscalationRequest, nil)
}

func (s *Store) Escalate(ctx context.Context, alertID int, currentLevel int) error {
	return s.EscalateAsOf(ctx, alertID, time.Time{})
}

func (s *Store) EscalateMany(ctx context.Context, alertIDs []int) ([]int, error) {
	return s.EscalateManyScoped(ctx, alertIDs, nil)
}

// EscalateManyScoped applies server-supplied Service Organization authority.
// Nil preserves the existing non-human compatibility path.
func (s *Store) EscalateManyScoped(ctx context.Context, alertIDs []int, organizationID *uuid.UUID) ([]int, error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.User)
	if err != nil {
		return nil, err
	}

	if len(alertIDs) == 0 {
		return nil, nil
	}

	err = validate.Range("AlertIDs", len(alertIDs), 1, 1)
	if err != nil {
		return nil, err
	}
	if err := s.CheckOrganization(ctx, s.db, alertIDs[0], organizationID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, validation.NewGenericError("alert not found")
		}
		return nil, err
	}
	err = s.EscalateAsOf(alertlog.WithProductOperation(ctx, alertlog.ProductEscalate), alertIDs[0], time.Time{})
	if err != nil {
		return nil, err
	}

	return alertIDs, nil
}

// EventAlertStatusUpdate is sent when an alert's status is updated.
//
// Note: It is not a guarantee that the status differs from the previous status in all cases.
type EventAlertStatusUpdate struct {
	AlertID int64
	Status  Status

	Created bool
}

func (s *Store) UpdateStatusByService(ctx context.Context, serviceID string, status Status) error {
	return s.UpdateStatusByServiceScoped(ctx, serviceID, status, nil)
}

// UpdateStatusByServiceScoped applies server-supplied Service Organization authority.
// Nil preserves the existing non-human compatibility path.
func (s *Store) UpdateStatusByServiceScoped(ctx context.Context, serviceID string, status Status, organizationID *uuid.UUID) (resultErr error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.Admin, permission.User)
	if err != nil {
		return err
	}

	err = validate.UUID("ServiceID", serviceID)
	if err != nil {
		return err
	}

	err = validate.OneOf("Status", status, StatusActive, StatusClosed)
	if err != nil {
		return err
	}

	op := alertlog.ProductAcknowledgeService
	if status == StatusClosed {
		op = alertlog.ProductCloseService
	}
	ctx, attempt := s.productAttempt(ctx, op)
	defer func() { resultErr = attempt.Finish(resultErr) }()
	tx, err := attempt.Begin()
	if err != nil {
		return err
	}

	if err := s.checkServiceOrganization(ctx, tx, serviceID, organizationID); err != nil {
		return err
	}

	err = gadb.New(tx).Alert_LockService(ctx, uuid.MustParse(serviceID))
	if err != nil {
		return err
	}

	t := alertlog.TypeAcknowledged
	if status == StatusClosed {
		t = alertlog.TypeClosed
	}
	if err := s.logDB.LogServiceTx(ctx, tx, serviceID, t, nil); err != nil {
		return productaudit.ErrUnavailable
	}

	_, err = tx.StmtContext(ctx, s.updateByStatusAndService).ExecContext(ctx, serviceID, status)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return err
	}

	err = attempt.Commit()
	if err != nil {
		return err
	}

	return nil
}

func (s *Store) UpdateManyAlertStatus(ctx context.Context, status Status, alertIDs []int, logMeta interface{}) ([]int, error) {
	return s.UpdateManyAlertStatusScoped(ctx, status, alertIDs, logMeta, nil)
}

// UpdateManyAlertStatusScoped applies server-supplied Service Organization authority.
// Nil preserves the existing non-human compatibility path.
func (s *Store) UpdateManyAlertStatusScoped(ctx context.Context, status Status, alertIDs []int, logMeta interface{}, organizationID *uuid.UUID) ([]int, error) {
	return s.updateManyAlertStatus(ctx, status, alertIDs, logMeta, organizationID, false)
}

func (s *Store) UpdateManyAlertStatusGlobal(ctx context.Context, status Status, alertIDs []int) ([]int, error) {
	if err := requireGlobalAlertAuthority(ctx); err != nil {
		return nil, err
	}
	return s.updateManyAlertStatus(ctx, status, alertIDs, nil, nil, true)
}

func (s *Store) updateManyAlertStatus(ctx context.Context, status Status, alertIDs []int, logMeta interface{}, organizationID *uuid.UUID, global bool) (result []int, resultErr error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.User)
	if err != nil {
		return nil, err
	}

	if len(alertIDs) == 0 {
		return nil, nil
	}

	err = validate.Many(
		validate.Range("AlertIDs", len(alertIDs), 1, maxBatch),
		validate.OneOf("Status", status, StatusActive, StatusClosed),
	)
	if err != nil {
		return nil, err
	}

	ids := make([]int64, len(alertIDs))
	for i, id := range alertIDs {
		ids[i] = int64(id)
	}

	op := alertlog.ProductAcknowledge
	if status == StatusClosed {
		op = alertlog.ProductClose
	}
	ctx, attempt := s.productAttempt(ctx, op)
	defer func() { resultErr = attempt.Finish(resultErr) }()
	tx, err := attempt.Begin()
	if err != nil {
		return nil, err
	}

	t := alertlog.TypeAcknowledged
	if status == StatusClosed {
		t = alertlog.TypeClosed
	}

	// Filter the explicit set before taking locks, then verify the same authority
	// again inside the transaction after the locks have been acquired.
	ids, err = scopedAlertIDs(ctx, tx, ids, organizationID, global)
	if err != nil {
		return nil, err
	}
	err = gadb.New(tx).Alert_LockManyAlertServices(ctx, ids)
	if err != nil {
		return nil, err
	}
	ids, err = scopedAlertIDs(ctx, tx, ids, organizationID, global)
	if err != nil {
		return nil, err
	}

	readIDs := func(stmt *sql.Stmt, args ...any) ([]int, error) {
		rows, err := tx.StmtContext(ctx, stmt).QueryContext(ctx, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var result []int
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			result = append(result, id)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		return result, nil
	}
	advancedIDs, err := readIDs(s.updateByIDAndStatus, status, ids)
	if err != nil {
		return nil, err
	}
	successfulIDs := advancedIDs
	source := permission.Source(ctx)
	if status == StatusActive && (organizationID != nil || global) && !permission.System(ctx) &&
		permission.User(ctx) && permission.UserID(ctx) != "" && source != nil && source.Type == permission.SourceTypeAuthProvider {
		// GraphQL validates human authority before supplying the Organization.
		// The SELECT excludes newly advanced IDs, so each alert is logged once
		// even if the input contained duplicates. Eligibility follows the live Step.
		additionalIDs, err := readIDs(s.selectActiveMultiAck, ids, sqlutil.IntArray(advancedIDs))
		if err != nil {
			return nil, err
		}
		successfulIDs = append(successfulIDs, additionalIDs...)
	}

	if err := s.logDB.LogManyTx(ctx, tx, successfulIDs, t, logMeta); err != nil {
		return nil, productaudit.ErrUnavailable
	}

	err = attempt.Commit()
	if err != nil {
		return nil, err
	}

	return successfulIDs, nil
}

func (s *Store) CreateTx(ctx context.Context, tx *sql.Tx, a *Alert) (*Alert, error) {
	return s.CreateTxScoped(ctx, tx, a, nil)
}

// CreateTxScoped applies server-supplied Service Organization authority.
// Nil preserves the existing non-human compatibility path.
func (s *Store) CreateTxScoped(ctx context.Context, tx *sql.Tx, a *Alert, organizationID *uuid.UUID) (*Alert, error) {
	n, err := a.Normalize() // validation
	if err != nil {
		return nil, err
	}

	if n.Status == StatusClosed {
		return nil, validation.NewFieldError("Status", "Cannot create a closed alert.")
	}
	err = permission.LimitCheckAny(ctx,
		permission.System,
		permission.Admin,
		permission.User,
		permission.MatchService(a.ServiceID),
	)
	if err != nil {
		return nil, err
	}

	if err := s.checkServiceOrganization(ctx, tx, n.ServiceID, organizationID); err != nil {
		return nil, err
	}
	err = gadb.New(tx).Alert_LockService(ctx, uuid.MustParse(a.ServiceID))
	if err != nil {
		return nil, err
	}

	n, meta, err := s._create(ctx, tx, *n)
	if err != nil {
		return nil, err
	}

	ctx = alertlog.WithProductOperation(ctx, alertlog.ProductCreate)
	if err := s.logDB.LogTx(ctx, tx, n.ID, alertlog.TypeCreated, meta); err != nil {
		return nil, productaudit.ErrUnavailable
	}

	ctx = log.WithFields(ctx, log.Fields{"AlertID": n.ID, "ServiceID": n.ServiceID})
	log.Logf(ctx, "Alert created.")
	metricCreatedTotal.WithLabelValues(n.ServiceID).Inc()

	return n, nil
}

func (s *Store) _create(ctx context.Context, tx *sql.Tx, a Alert) (*Alert, *alertlog.CreatedMetaData, error) {
	var meta alertlog.CreatedMetaData

	key := *a.DedupKey()
	if a.Source == SourceManual {
		key.Type = "manual-" + key.Type
	}
	row := tx.StmtContext(ctx, s.insert).QueryRowContext(ctx, a.Summary, a.Details, a.ServiceID, a.Source, a.Status, key)
	err := row.Scan(&a.ID, &a.CreatedAt)
	if err != nil {
		return nil, nil, err
	}

	hasSteps, err := gadb.New(tx).Alert_ServiceEPHasSteps(ctx, uuid.MustParse(a.ServiceID))
	if err != nil {
		return nil, nil, err
	}
	meta.EPNoSteps = !hasSteps
	return &a, &meta, nil
}

// CreateOrUpdateTx returns `isNew` to indicate if the returned alert was a new one.
// It is the caller's responsibility to log alert creation if the transaction is committed (and isNew is true).
func (s *Store) CreateOrUpdateTx(ctx context.Context, tx *sql.Tx, a *Alert) (*Alert, bool, error) {
	return s.CreateOrUpdateTxScoped(ctx, tx, a, nil)
}

// CreateOrUpdateTxScoped applies server-supplied Service Organization authority.
// Nil preserves the existing non-human compatibility path.
func (s *Store) CreateOrUpdateTxScoped(ctx context.Context, tx *sql.Tx, a *Alert, organizationID *uuid.UUID) (*Alert, bool, error) {
	err := permission.LimitCheckAny(ctx,
		permission.System,
		permission.Admin,
		permission.User,
		permission.MatchService(a.ServiceID),
	)
	if err != nil {
		return nil, false, err
	}
	/*
		- if new status is triggered, create or return existing

		- if new status is ack, old is trig, ack and return existing
		- if new status is ack, old is ack, return existing
		- if new status is ack, old is close, return nil

		- if new status is close, old is ack or trig, close, return existing
		- if new status is close, old is close, return nil
	*/

	n, err := a.Normalize() // validation
	if err != nil {
		return nil, false, err
	}

	if err := s.checkServiceOrganization(ctx, tx, n.ServiceID, organizationID); err != nil {
		return nil, false, err
	}
	err = gadb.New(tx).Alert_LockService(ctx, uuid.MustParse(n.ServiceID))
	if err != nil {
		return nil, false, err
	}

	var inserted bool
	var logType alertlog.Type
	var meta interface{}
	switch n.Status {
	case StatusTriggered:
		var m alertlog.CreatedMetaData
		err = tx.Stmt(s.createUpdNew).
			QueryRowContext(ctx, n.Summary, n.Details, n.ServiceID, n.Source, n.DedupKey()).
			Scan(&n.ID, &n.Summary, &n.Details, &n.Status, &n.Source, &n.CreatedAt, &inserted)
		if !inserted {
			logType = alertlog.TypeDuplicateSupressed
		} else {
			logType = alertlog.TypeCreated
			hasSteps, err := gadb.New(tx).Alert_ServiceEPHasSteps(ctx, uuid.MustParse(n.ServiceID))
			if err != nil {
				return nil, false, err
			}
			m.EPNoSteps = !hasSteps
		}
		meta = &m
	case StatusActive:
		var oldStatus Status
		err = tx.Stmt(s.createUpdAck).
			QueryRowContext(ctx, n.ServiceID, n.DedupKey()).
			Scan(&n.ID, &n.Summary, &n.Details, &oldStatus, &n.CreatedAt)
		if oldStatus != n.Status {
			logType = alertlog.TypeAcknowledged
		}
	case StatusClosed:
		err = tx.Stmt(s.createUpdClose).
			QueryRowContext(ctx, n.ServiceID, n.DedupKey()).
			Scan(&n.ID, &n.Summary, &n.Details, &n.CreatedAt)
		logType = alertlog.TypeClosed
	}
	if errors.Is(err, sql.ErrNoRows) {
		// already closed/doesn't exist
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if logType == alertlog.TypeDuplicateSupressed {
		recent, err := gadb.New(tx).AlertLog_HasRecentDuplicate(ctx, int64(n.ID))
		if err != nil {
			return nil, false, productaudit.ErrUnavailable
		}
		if recent {
			return n, inserted, nil
		}
	}
	if logType != "" {
		src := permission.Source(ctx)
		if src != nil && src.Type == permission.SourceTypeIntegrationKey && permission.Service(ctx) {
			if alertlog.ProductOperationFromContext(ctx) != alertlog.ProductIntegrationIngress {
				ctx = alertlog.WithProductOperation(ctx, alertlog.ProductIntegrationIngress)
			}
		}
		if err := s.logDB.LogTx(ctx, tx, n.ID, logType, meta); err != nil {
			return nil, false, productaudit.ErrUnavailable
		}
	}

	return n, inserted, nil
}

// CreateOrUpdate will create an alert or log a "duplicate suppressed message" if
// Status is Triggered. If Status is Closed, it will close and return the result.
//
// In the case that Status is closed but a matching alert is not present, nil is returned.
// Otherwise the current alert is returned.
func (s *Store) CreateOrUpdate(ctx context.Context, a *Alert) (*Alert, bool, error) {
	return s.CreateOrUpdateScoped(ctx, a, nil)
}

// CreateOrUpdateWithMeta behaves the same as CreateOrUpdate, but also sets metadata on the alert if it is new.
func (s *Store) CreateOrUpdateWithMeta(ctx context.Context, a *Alert, meta map[string]string) (*Alert, bool, error) {
	return s.createOrUpdate(ctx, a, meta, nil)
}

// CreateOrUpdateScoped checks Service authority before reading dedup-specific state.
func (s *Store) CreateOrUpdateScoped(ctx context.Context, a *Alert, organizationID *uuid.UUID) (*Alert, bool, error) {
	return s.createOrUpdate(ctx, a, nil, organizationID)
}

func (s *Store) createOrUpdate(ctx context.Context, a *Alert, meta map[string]string, organizationID *uuid.UUID) (result *Alert, resultNew bool, resultErr error) {
	err := permission.LimitCheckAny(ctx,
		permission.System,
		permission.Admin,
		permission.User,
		permission.MatchService(a.ServiceID),
	)
	if err != nil {
		return nil, false, err
	}

	op := alertlog.ProductOperationFromContext(ctx)
	if src := permission.Source(ctx); src != nil && src.Type == permission.SourceTypeIntegrationKey && permission.Service(ctx) {
		op = alertlog.ProductIntegrationIngress
	}
	ctx, attempt := s.productAttempt(ctx, op)
	defer func() { resultErr = attempt.Finish(resultErr) }()
	tx, err := attempt.Begin()
	if err != nil {
		return nil, false, err
	}

	n, isNew, err := s.CreateOrUpdateTxScoped(ctx, tx, a, organizationID)
	if err != nil {
		return nil, false, err
	}

	// Set metadata only if meta is not nil and isNew is true
	if meta != nil && isNew {
		err = s.SetMetadataTx(ctx, tx, n.ID, meta)
		if err != nil {
			return nil, false, err
		}
	}

	if err := attempt.Commit(); err != nil {
		return nil, false, err
	}

	if n == nil {
		return nil, false, nil
	}
	if isNew {
		ctx = log.WithFields(ctx, log.Fields{"AlertID": n.ID, "ServiceID": n.ServiceID})
		log.Logf(ctx, "Alert created.")
		metricCreatedTotal.WithLabelValues(n.ServiceID).Inc()
	}

	return n, isNew, nil
}

func (s *Store) UpdateStatusTx(ctx context.Context, tx *sql.Tx, id int, stat Status) error {
	var _stat gadb.EnumAlertStatus
	_stat, err := gadb.New(tx).Alert_GetStatusAndLockService(ctx, int64(id))
	if err != nil {
		return err
	}
	if _stat == gadb.EnumAlertStatusClosed {
		return logError{isAlreadyClosed: true, alertID: id, _type: alertlog.TypeClosed, logDB: s.logDB}
	}
	if _stat == gadb.EnumAlertStatusActive && stat == StatusActive {
		multiAck, err := gadb.New(tx).Alert_AlertMultiAck(ctx, int64(id))
		if err != nil {
			return err
		}
		if !multiAck {
			return logError{isAlreadyAcknowledged: true, alertID: id, _type: alertlog.TypeAcknowledged, logDB: s.logDB}
		}

		// The alert is already acknowledged, but the current step is multi-ack,
		// so we still want a record of who acknowledged and when. The status is
		// unchanged, so return before the update below.
		return s.logStatusUpdate(ctx, tx, id, alertlog.TypeAcknowledged, alertlog.ProductAcknowledge)
	}

	_, err = tx.Stmt(s.update).ExecContext(ctx, id, stat)
	if err != nil {
		return err
	}

	if stat == StatusClosed {
		return s.logStatusUpdate(ctx, tx, id, alertlog.TypeClosed, alertlog.ProductClose)
	} else if stat == StatusActive {
		return s.logStatusUpdate(ctx, tx, id, alertlog.TypeAcknowledged, alertlog.ProductAcknowledge)
	} else if stat != StatusTriggered {
		log.Log(ctx, errors.Errorf("unknown/unhandled alert status update: %s", stat))
	}

	return nil
}

func (s *Store) logStatusUpdate(ctx context.Context, tx *sql.Tx, id int, event alertlog.Type, op alertlog.ProductOperation) error {
	if actor := productaudit.BusinessActor(ctx); actor.Kind == "human" || actor.RepresentedHumanID != uuid.Nil {
		ctx = alertlog.WithProductOperation(ctx, op)
	}
	if err := s.logDB.LogTx(ctx, tx, id, event, nil); err != nil {
		return productaudit.ErrUnavailable
	}
	return nil
}

func (s *Store) UpdateStatus(ctx context.Context, id int, stat Status) error {
	err := validate.OneOf("Status", stat, StatusTriggered, StatusActive, StatusClosed)
	if err != nil {
		return err
	}
	err = s.canTouchAlert(ctx, id)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlutil.Rollback(ctx, "alert: update status", tx)

	err = s.UpdateStatusTx(ctx, tx, id, stat)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) FindOne(ctx context.Context, id int) (*Alert, error) {
	return s.FindOneScoped(ctx, id, nil)
}

// FindOneScoped applies server-supplied Service Organization authority.
// Nil preserves the existing non-human compatibility path.
func (s *Store) FindOneScoped(ctx context.Context, id int, organizationID *uuid.UUID) (*Alert, error) {
	alerts, err := s.FindManyScoped(ctx, []int{id}, organizationID)
	if err != nil {
		return nil, err
	}
	// If alert is not found
	if len(alerts) == 0 {
		return nil, sql.ErrNoRows
	}
	return &alerts[0], nil
}

func (s *Store) FindMany(ctx context.Context, alertIDs []int) ([]Alert, error) {
	return s.FindManyScoped(ctx, alertIDs, nil)
}

// FindManyScoped applies server-supplied Service Organization authority.
// Nil preserves the existing non-human compatibility path.
func (s *Store) FindManyScoped(ctx context.Context, alertIDs []int, organizationID *uuid.UUID) ([]Alert, error) {
	return s.findManyAlerts(ctx, alertIDs, organizationID, false)
}

func (s *Store) FindManyGlobal(ctx context.Context, alertIDs []int) ([]Alert, error) {
	if err := requireGlobalAlertAuthority(ctx); err != nil {
		return nil, err
	}
	return s.findManyAlerts(ctx, alertIDs, nil, true)
}

func (s *Store) findManyAlerts(ctx context.Context, alertIDs []int, organizationID *uuid.UUID, global bool) ([]Alert, error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.User)
	if err != nil {
		return nil, err
	}
	if len(alertIDs) == 0 {
		return nil, nil
	}

	err = validate.Range("AlertIDs", len(alertIDs), 1, maxBatch)
	if err != nil {
		return nil, err
	}

	if err := checkOrganizationID(organizationID); err != nil {
		return nil, err
	}
	rows, err := s.findMany.QueryContext(ctx, sqlutil.IntArray(alertIDs), organizationID, global)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	alerts := make([]Alert, 0, len(alertIDs))

	for rows.Next() {
		var a Alert
		err = a.scanFrom(rows.Scan)
		if err != nil {
			return nil, err
		}
		alerts = append(alerts, a)
	}

	return alerts, nil
}

func (s *Store) State(ctx context.Context, alertIDs []int) ([]State, error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.User)
	if err != nil {
		return nil, err
	}

	err = validate.Range("AlertIDs", len(alertIDs), 1, maxBatch)
	if err != nil {
		return nil, err
	}

	var t sqlutil.NullTime
	rows, err := s.epState.QueryContext(ctx, sqlutil.IntArray(alertIDs))
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]State, 0, len(alertIDs))
	for rows.Next() {
		var s State
		err = rows.Scan(&s.ID, &t, &s.RepeatCount, &s.StepNumber)
		if t.Valid {
			s.LastEscalation = t.Time
		}
		if err != nil {
			return nil, err
		}
		list = append(list, s)
	}

	return list, nil
}

func (s *Store) Feedback(ctx context.Context, alertIDs []int) ([]Feedback, error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.User)
	if err != nil {
		return nil, err
	}
	err = validate.Range("AlertIDs", len(alertIDs), 1, maxBatch)
	if err != nil {
		return nil, err
	}

	ids := make([]int32, 0, len(alertIDs))
	for _, id := range alertIDs {
		ids = append(ids, int32(id))
	}

	rows, err := gadb.New(s.db).Alert_GetAlertFeedback(ctx, ids)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result []Feedback

	for _, r := range rows {
		result = append(result, Feedback{ID: int(r.AlertID), NoiseReason: r.NoiseReason})
	}
	return result, nil
}

func (s *Store) productAttempt(ctx context.Context, op alertlog.ProductOperation) (context.Context, *productaudit.Attempt) {
	correlation := productaudit.CorrelationFor(ctx)
	ctx = productaudit.WithCorrelation(ctx, correlation)
	ctx = alertlog.WithProductOperation(ctx, op)
	attempt := productaudit.NewAttempt(ctx, s.db, productaudit.Event{
		Operation: productaudit.Operation(op), Correlation: correlation, Actor: productaudit.BusinessActor(ctx),
	})
	return alertlog.WithProductAttempt(ctx, attempt), attempt
}
