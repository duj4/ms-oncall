package graphqlapp

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/alert/alertmetrics"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/nfymsg"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/search"
	"github.com/target/goalert/service"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/util/timeutil"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

type (
	Alert              App
	AlertMetric        App
	AlertLogEntry      App
	AlertLogEntryState App
)

func (a *App) Alert() graphql2.AlertResolver                 { return (*Alert)(a) }
func (a *App) AlertMetric() graphql2.AlertMetricResolver     { return (*AlertMetric)(a) }
func (a *App) AlertLogEntry() graphql2.AlertLogEntryResolver { return (*AlertLogEntry)(a) }

func (a *AlertLogEntry) MessageID(ctx context.Context, obj *alertlog.Entry) (*string, error) {
	id := obj.MessageID(ctx)
	if id == "" {
		return nil, nil
	}

	return &id, nil
}

func (a *AlertLogEntry) ID(ctx context.Context, obj *alertlog.Entry) (int, error) {
	e := *obj
	return e.ID(), nil
}

func (a *AlertMetric) TimeToAck(ctx context.Context, obj *alertmetrics.Metric) (*timeutil.ISODuration, error) {
	dur := timeutil.ISODurationFromTime(obj.TimeToAck)
	return &dur, nil
}

func (a *AlertMetric) TimeToClose(ctx context.Context, obj *alertmetrics.Metric) (*timeutil.ISODuration, error) {
	dur := timeutil.ISODurationFromTime(obj.TimeToClose)
	return &dur, nil
}

func (a *AlertLogEntry) Timestamp(ctx context.Context, obj *alertlog.Entry) (*time.Time, error) {
	e := *obj
	t := e.Timestamp()
	return &t, nil
}

func (a *AlertLogEntry) Message(ctx context.Context, obj *alertlog.Entry) (string, error) {
	if err := (*App)(a).authorizeAlert(ctx, obj.AlertID()); err != nil {
		return "", err
	}
	subject := obj.Subject()
	if subject != nil && subject.Type == alertlog.SubjectTypeIntegrationKey && subject.ID != "" {
		if authority, err := integrationKeyManagementAuthority(ctx); err == nil {
			_, key, err := authority.keyTarget(ctx, a.DB, subject.ID)
			if err == nil {
				// Tie the current authorized Key to the persisted log and Alert.
				// Unknown, deleted, or mismatched historical subjects stay generic.
				var related bool
				err = a.DB.QueryRowContext(ctx, `
					SELECT EXISTS (
						SELECT FROM alert_logs l JOIN alerts a ON a.id = l.alert_id
						JOIN integration_keys k ON k.audit_resource_id = $4 AND k.id = $5
						                         AND k.service_id = a.service_id
						WHERE l.id = $1 AND a.id = $2 AND a.service_id = $3
						AND l.sub_type = 'integration_key'
						AND ((l.sub_integration_key_audit_id = $4
						      AND (l.sub_integration_key_id IS NULL OR l.sub_integration_key_id = $5))
						     OR (l.sub_integration_key_audit_id IS NULL AND l.sub_integration_key_id = $5))
					)`, obj.ID(), obj.AlertID(), key.ServiceID, key.AuditResourceID, key.ID).Scan(&related)
				if err == nil && related {
					return obj.StringWithIntegrationName(ctx, key.Name), nil
				}
			}
		}
	}
	return obj.String(ctx), nil
}

func notificationStateFromSendResult(s notification.Status, formattedSrc string) *graphql2.NotificationState {
	var status graphql2.NotificationStatus
	switch s.State {
	case notification.StateFailedTemp, notification.StateFailedPerm:
		status = "ERROR"
	case notification.StateSent, notification.StateDelivered:
		status = "OK"
	}

	var prefix string
	switch s.State {
	case notification.StatePending:
		prefix = "Pending"
	case notification.StateSending:
		prefix = "Sending"
	case notification.StateSent:
		prefix = "Sent"
	case notification.StateDelivered:
		prefix = "Delivered"
	case notification.StateRead:
		prefix = "Read"
	case notification.StateFailedTemp, notification.StateFailedPerm:
		prefix = "Failed"
	default:
		prefix = "Unknown"
	}

	details := nfymsg.DiagnosticText(s.Details)
	if details == "" {
		details = prefix
	} else if !strings.EqualFold(prefix, details) {
		details = prefix + ": " + details
	}

	if s.Age >= 2*time.Minute {
		details += fmt.Sprintf(" (after %s)", friendlyDuration(s.Age.Truncate(time.Minute)))
	}

	return &graphql2.NotificationState{
		Details:           details,
		Status:            &status,
		FormattedSrcValue: formattedSrc,
	}
}

func friendlyDuration(dur time.Duration) string {
	var parts []string
	hr := dur / time.Hour
	if hr > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hr))
		dur -= hr * time.Hour
	}
	min := dur / time.Minute
	if min > 0 {
		parts = append(parts, fmt.Sprintf("%dm", min))
	}

	return strings.Join(parts, " ")
}

func (a *AlertLogEntry) escalationState(ctx context.Context, obj *alertlog.Entry) (*graphql2.NotificationState, error) {
	e := *obj

	meta, ok := e.Meta(ctx).(*alertlog.EscalationMetaData)
	if !ok || meta == nil || !meta.NoOneOnCall {
		return nil, nil
	}

	status := graphql2.NotificationStatusWarn
	return &graphql2.NotificationState{
		Details: "No one was on-call",
		Status:  &status,
	}, nil
}

func (a *AlertLogEntry) notificationSentState(ctx context.Context, obj *alertlog.Entry) (*graphql2.NotificationState, error) {
	e := *obj
	meta, ok := e.Meta(ctx).(*alertlog.NotificationMetaData)
	if !ok || meta == nil {
		return nil, nil
	}

	messageID, err := uuid.Parse(meta.MessageID)
	if err != nil {
		return nil, nil
	}
	var governed, member bool
	err = a.DB.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT FROM logical_alert_notifications WHERE id = $1),
		       EXISTS (SELECT FROM logical_alert_notification_members WHERE notification_id = $1 AND alert_id = $2)`,
		messageID, obj.AlertID()).Scan(&governed, &member)
	if err != nil {
		return nil, err
	}
	if governed && !member {
		return nil, nil
	}
	s, err := (*App)(a).FindOneNotificationMessageStatus(ctx, meta.MessageID)
	if err != nil {
		return nil, errors.Wrap(err, "find alert log state")
	}
	if s == nil {
		return nil, nil
	}

	if governed && authorizeMessageDiagnostics(ctx) != nil {
		safe := s.Status
		safe.Details = ""
		return notificationStateFromSendResult(safe, ""), nil
	}
	return notificationStateFromSendResult(s.Status, s.SrcValue), nil
}

func (a *AlertLogEntry) createdState(ctx context.Context, obj *alertlog.Entry) (*graphql2.NotificationState, error) {
	e := *obj
	meta, ok := e.Meta(ctx).(*alertlog.CreatedMetaData)
	if !ok || meta == nil || !meta.EPNoSteps {
		return nil, nil
	}

	status := graphql2.NotificationStatusWarn
	return &graphql2.NotificationState{
		Details: "No escalation policy steps",
		Status:  &status,
	}, nil
}

func (a *AlertLogEntry) State(ctx context.Context, obj *alertlog.Entry) (*graphql2.NotificationState, error) {
	if err := (*App)(a).authorizeAlert(ctx, obj.AlertID()); err != nil {
		return nil, err
	}
	switch obj.Type() {
	case alertlog.TypeCreated:
		return a.createdState(ctx, obj)
	case alertlog.TypeNotificationSent:
		return a.notificationSentState(ctx, obj)
	case alertlog.TypeEscalated:
		return a.escalationState(ctx, obj)
	}
	return nil, nil
}

func (q *Query) Alert(ctx context.Context, alertID int) (*alert.Alert, error) {
	a, err := (*App)(q).FindOneAlert(ctx, alertID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

/*
 * Merges favorites and user-specified serviceIDs in opts.FilterByServiceID
 */
func (q *Query) mergeFavorites(ctx context.Context, svcs []string) ([]string, error) {
	targets, err := q.FavoriteStore.FindAll(ctx, q.DB, permission.UserID(ctx), []assignment.TargetType{assignment.TargetTypeService})
	if err != nil {
		return nil, err
	}

	if len(svcs) == 0 {
		for _, t := range targets {
			svcs = append(svcs, t.TargetID())
		}
	} else {
		// favorites AND serviceIDs
		m := make(map[string]bool, len(svcs))
		for _, o := range svcs {
			m[o] = true
		}
		// empty slice
		svcs = svcs[:0]

		for _, t := range targets {
			if !m[t.TargetID()] {
				continue
			}
			svcs = append(svcs, t.TargetID())
		}
	}

	return svcs, nil
}

func (q *Query) Alerts(ctx context.Context, opts *graphql2.AlertSearchOptions) (conn *graphql2.AlertConnection, err error) {
	if opts == nil {
		opts = new(graphql2.AlertSearchOptions)
	}
	allNormal := opts.AllNormalOrganizations != nil && *opts.AllNormalOrganizations
	var organizationID *uuid.UUID
	if allNormal {
		if opts.TargetOrganizationID != nil {
			return nil, validation.NewGenericError("choose one Alert search scope")
		}
	} else {
		organizationID, err = (*App)(q).rootListScope(ctx, opts.TargetOrganizationID)
		if err != nil {
			return nil, err
		}
	}
	searchScope := "local"
	if allNormal {
		searchScope = "all-normal"
	} else if organizationID != nil {
		searchScope = organizationID.String()
	}

	var s alert.SearchOptions
	if opts.First != nil {
		s.Limit = *opts.First
	}

	if s.Limit == 0 {
		s.Limit = 15
	}
	if opts.Search != nil {
		s.Search = *opts.Search
	}
	s.Omit = opts.Omit
	err = validate.Many(
		validate.Range("ServiceIDs", len(opts.FilterByServiceID), 0, 50),
		validate.Range("First", s.Limit, 1, 1000),
	)
	if err != nil {
		return nil, err
	}

	hasCursor := opts.After != nil && *opts.After != ""

	if hasCursor {
		err = search.ParseCursor(*opts.After, &s)
		if err != nil {
			return nil, errors.Wrap(err, "parse cursor")
		}
		if s.Scope != searchScope {
			return nil, validation.NewGenericError("Alert search scope changed")
		}
	} else {
		s.Scope = searchScope
		s.IncludeNotified = opts.IncludeNotified != nil && *opts.IncludeNotified
		if opts.FavoritesOnly != nil && *opts.FavoritesOnly {
			s.ServiceFilter.IDs, err = q.mergeFavorites(ctx, opts.FilterByServiceID)
			if err != nil {
				return nil, err
			}
			// used to potentially return an empty array of alerts
			s.ServiceFilter.Valid = true
		} else {
			s.ServiceFilter.IDs = opts.FilterByServiceID
			if s.ServiceFilter.IDs != nil {
				s.ServiceFilter.Valid = true
			}
		}

		for _, f := range opts.FilterByStatus {
			switch f {
			case graphql2.AlertStatusStatusAcknowledged:
				s.Status = append(s.Status, alert.StatusActive)
			case graphql2.AlertStatusStatusUnacknowledged:
				s.Status = append(s.Status, alert.StatusTriggered)
			case graphql2.AlertStatusStatusClosed:
				s.Status = append(s.Status, alert.StatusClosed)
			}
		}
		if opts.Sort != nil {
			switch *opts.Sort {
			case graphql2.AlertSearchSortStatusID:
				s.Sort = alert.SortModeStatusID
			case graphql2.AlertSearchSortDateID:
				s.Sort = alert.SortModeDateID
			case graphql2.AlertSearchSortDateIDReverse:
				s.Sort = alert.SortModeDateIDReverse
			}
		}
		if opts.CreatedBefore != nil {
			s.Before = *opts.CreatedBefore
		}
		if opts.NotCreatedBefore != nil {
			s.NotBefore = *opts.NotCreatedBefore
		}
		if opts.ClosedBefore != nil {
			s.ClosedBefore = *opts.ClosedBefore
		}
		if opts.NotClosedBefore != nil {
			s.NotClosedBefore = *opts.NotClosedBefore
		}
	}

	if s.IncludeNotified {
		s.NotifiedUserID = permission.UserID(ctx)
	}
	s.Limit++

	var alerts []alert.Alert
	if allNormal {
		alerts, err = q.AlertStore.SearchGlobal(ctx, &s)
	} else {
		alerts, err = q.AlertStore.SearchScoped(ctx, &s, organizationID)
	}
	if err != nil {
		return conn, err
	}

	conn = new(graphql2.AlertConnection)
	conn.PageInfo = &graphql2.PageInfo{}
	if len(alerts) == s.Limit {
		conn.PageInfo.HasNextPage = true
		alerts = alerts[:len(alerts)-1]
	}
	conn.Nodes = alerts
	if len(alerts) > 0 {
		s.After.ID = conn.Nodes[len(conn.Nodes)-1].ID
		s.After.Status = conn.Nodes[len(conn.Nodes)-1].Status
		s.After.Created = conn.Nodes[len(conn.Nodes)-1].CreatedAt
		cur, err := search.Cursor(s)
		if err != nil {
			return nil, errors.Wrap(err, "serialize cursor")
		}
		conn.PageInfo.EndCursor = &cur
	}

	return conn, nil
}

func (a *Alert) ID(ctx context.Context, raw *alert.Alert) (string, error) {
	return strconv.Itoa(raw.ID), nil
}

func (a *Alert) Status(ctx context.Context, raw *alert.Alert) (graphql2.AlertStatus, error) {
	switch raw.Status {
	case alert.StatusTriggered:
		return graphql2.AlertStatusStatusUnacknowledged, nil
	case alert.StatusClosed:
		return graphql2.AlertStatusStatusClosed, nil
	case alert.StatusActive:
		return graphql2.AlertStatusStatusAcknowledged, nil
	}
	return "", errors.New("unknown alert status " + string(raw.Status))
}

func (a *Alert) AlertID(ctx context.Context, raw *alert.Alert) (int, error) {
	return raw.ID, nil
}

func (a *Alert) State(ctx context.Context, raw *alert.Alert) (*alert.State, error) {
	return (*App)(a).FindOneAlertState(ctx, raw.ID)
}

func (a *Alert) Service(ctx context.Context, raw *alert.Alert) (*service.Service, error) {
	current, err := (*App)(a).currentAlertParent(ctx, raw)
	if err != nil {
		return nil, err
	}
	return (*App)(a).FindOneService(ctx, current.ServiceID)
}

func (a *Alert) Metrics(ctx context.Context, raw *alert.Alert) (*alertmetrics.Metric, error) {
	return (*App)(a).FindOneAlertMetric(ctx, raw.ID)
}

func (m *Mutation) CreateAlert(ctx context.Context, input graphql2.CreateAlertInput) (*alert.Alert, error) {
	organizationID, scopeErr := (*App)(m).rootReadScope(ctx, assignment.TargetTypeService, input.ServiceID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	// An alert when created will always have triggered status
	a := &alert.Alert{
		ServiceID: input.ServiceID,
		Summary:   input.Summary,
		Status:    alert.StatusTriggered,
	}

	if input.Details != nil {
		a.Details = *input.Details
	}

	if input.Sanitize != nil && *input.Sanitize {
		a.Summary = validate.SanitizeText(a.Summary, alert.MaxSummaryLength)
		a.Details = validate.SanitizeText(a.Details, alert.MaxDetailsLength)
	}

	if input.Dedup != nil {
		a.Dedup = alert.NewUserDedup(*input.Dedup)
	}

	var meta map[string]string
	if input.Meta != nil {
		meta = make(map[string]string, len(input.Meta))
		for _, m := range input.Meta {
			meta[m.Key] = m.Value
		}

		// early validation of metadata, not required, but prevents starting a transaction and holding the service lock if we know metadata is invalid
		err := alert.ValidateMetadata(meta)
		if err != nil {
			return nil, err
		}
	}

	var newAlert *alert.Alert
	err := withProductAuditTx(ctx, m.DB, productaudit.Operation(alertlog.ProductCreate), func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		// Alert history owns the success witness.
		target.NoChange = true
		var err error
		newAlert, err = m.AlertStore.CreateTxScoped(ctx, tx, a, organizationID)
		if err != nil {
			return err
		}

		if meta != nil {
			err = m.AlertStore.SetMetadataTx(ctx, tx, newAlert.ID, meta)
			if err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return newAlert, nil
}

func (a *Alert) NoiseReason(ctx context.Context, raw *alert.Alert) (*string, error) {
	am, err := (*App)(a).FindOneAlertFeedback(ctx, raw.ID)
	if err != nil {
		return nil, err
	}
	if am == nil {
		return nil, nil
	}
	if am.NoiseReason == "" {
		return nil, nil
	}
	return &am.NoiseReason, nil
}

func (m *Mutation) SetAlertNoiseReason(ctx context.Context, input graphql2.SetAlertNoiseReasonInput) (bool, error) {
	_, err := m.UpdateAlerts(ctx, graphql2.UpdateAlertsInput{
		AlertIDs: []int{input.AlertID}, NoiseReason: &input.NoiseReason,
	})
	return err == nil, err
}

func (a *Alert) RecentEvents(ctx context.Context, obj *alert.Alert, opts *graphql2.AlertRecentEventsOptions) (*graphql2.AlertLogEntryConnection, error) {
	return (*App)(a).RecentAlertEvents(ctx, opts, alertlog.SearchOptions{FilterAlertIDs: []int{obj.ID}})
}

func (a *App) RecentAlertEvents(ctx context.Context, opts *graphql2.AlertRecentEventsOptions, s alertlog.SearchOptions) (*graphql2.AlertLogEntryConnection, error) {
	var organizationID *uuid.UUID
	for _, id := range s.FilterAlertIDs {
		target, err := a.alertTargetScope(ctx, id)
		if err != nil {
			return nil, err
		}
		if organizationID != nil && (target == nil || *organizationID != *target) {
			return nil, permission.NewAccessDenied("Alert event targets must share an Organization")
		}
		organizationID = target
		if err := a.AlertStore.CheckOrganization(ctx, a.DB, id, target); err != nil {
			return nil, err
		}
	}
	if s.FilterServiceID != nil {
		target, err := a.rootReadScope(ctx, assignment.TargetTypeService, s.FilterServiceID.String())
		if err != nil {
			return nil, err
		}
		if organizationID != nil && (target == nil || *organizationID != *target) {
			return nil, permission.NewAccessDenied("Alert event targets must share an Organization")
		}
		if target != nil {
			if _, err := a.ServiceStore.FindOne(ctx, s.FilterServiceID.String(), target); err != nil {
				return nil, err
			}
		}
		organizationID = target
	}

	if opts == nil {
		opts = new(graphql2.AlertRecentEventsOptions)
	}

	if opts.After != nil && *opts.After != "" {
		var cursor struct {
			After alertlog.SearchCursor `json:"a"`
		}
		if err := search.ParseCursor(*opts.After, &cursor); err != nil {
			return nil, err
		}
		s.After = cursor.After
	}

	if opts.Limit != nil {
		s.Limit = *opts.Limit
	}
	if s.Limit == 0 {
		s.Limit = search.DefaultMaxResults
	}
	s.Since = opts.Since

	s.Limit++

	logs, err := a.AlertLogStore.SearchScoped(ctx, &s, organizationID)
	if err != nil {
		return nil, err
	}
	conn := new(graphql2.AlertLogEntryConnection)
	conn.PageInfo = &graphql2.PageInfo{}
	if len(logs) == s.Limit {
		logs = logs[:len(logs)-1]
		conn.PageInfo.HasNextPage = true
	}
	if len(logs) > 0 {
		last := logs[len(logs)-1]
		cur, err := search.Cursor(struct {
			After alertlog.SearchCursor `json:"a"`
		}{After: alertlog.SearchCursor{ID: last.ID()}})
		if err != nil {
			return nil, err
		}
		conn.PageInfo.EndCursor = &cur
	}
	conn.Nodes = logs
	return conn, err
}

// PendingNotifications returns a list of notifications that are waiting to be sent
func (a *Alert) PendingNotifications(ctx context.Context, obj *alert.Alert) ([]graphql2.AlertPendingNotification, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return nil, err
	}

	current, err := (*App)(a).currentAlertParent(ctx, obj)
	if err != nil {
		return nil, err
	}
	rows, err := gadb.New(a.DB).AllPendingMsgDests(ctx, gadb.AllPendingMsgDestsParams{
		AlertID:   int64(obj.ID),
		ServiceID: uuid.MustParse(current.ServiceID),
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var result []graphql2.AlertPendingNotification
	for _, r := range rows {
		switch {
		case r.CmDest.Valid && r.UserName.Valid:
			typeInfo, err := a.DestReg.TypeInfo(ctx, r.CmDest.DestV1.Type)
			if err != nil {
				log.Log(ctx, errors.Wrap(err, "lookup type info"))
				result = append(result, graphql2.AlertPendingNotification{
					Destination: fmt.Sprintf("%s (unknown)", r.UserName.String),
				})
				break
			}

			result = append(result, graphql2.AlertPendingNotification{
				Destination: fmt.Sprintf("%s (%s)", r.UserName.String, typeInfo.Name),
			})
		case r.NcName.Valid && r.NcDest.Valid:
			typeInfo, err := a.DestReg.TypeInfo(ctx, r.NcDest.DestV1.Type)
			if err != nil {
				log.Log(ctx, errors.Wrap(err, "lookup type info"))
				result = append(result, graphql2.AlertPendingNotification{
					Destination: fmt.Sprintf("%s (unknown)", r.NcName.String),
				})
				break
			}
			dispInfo, err := (*App)(a).destinationDisplayInfo(ctx, r.NcDest.DestV1)
			if err != nil {
				log.Log(ctx, errors.Wrap(err, "lookup display info"))
				result = append(result, graphql2.AlertPendingNotification{
					Destination: fmt.Sprintf("unknown (%s)", typeInfo.Name),
				})
				break
			}

			result = append(result, graphql2.AlertPendingNotification{
				Destination: fmt.Sprintf("%s (%s)", dispInfo.Text, typeInfo.Name),
			})
		default:
			log.Debugf(ctx, "unknown destination type for pending notification for alert %d", obj.ID)
		}
	}

	return result, nil
}

func (m *Mutation) EscalateAlerts(ctx context.Context, ids []int) ([]alert.Alert, error) {
	if err := validate.Range("AlertIDs", len(ids), 1, 1); err != nil {
		return nil, err
	}
	organizationID, scopeErr := (*App)(m).alertTargetScope(ctx, ids[0])
	if scopeErr != nil {
		return nil, scopeErr
	}

	ids, err := m.AlertStore.EscalateManyScoped(ctx, ids, organizationID)
	if err != nil {
		return nil, err
	}

	return m.AlertStore.FindManyScoped(ctx, ids, organizationID)
}

func (m *Mutation) UpdateAlerts(ctx context.Context, args graphql2.UpdateAlertsInput) ([]alert.Alert, error) {
	if (args.NewStatus == nil) == (args.NoiseReason == nil) {
		return nil, validation.NewGenericError("provide exactly one of 'newStatus' or 'noiseReason'")
	}
	if err := validate.Range("AlertIDs", len(args.AlertIDs), 1, 500); err != nil {
		return nil, err
	}
	organizationID, global, scopeErr := alertBatchScope(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}

	var updatedIDs []int
	if args.NewStatus != nil {
		err := validate.OneOf("Status", *args.NewStatus, graphql2.AlertStatusStatusAcknowledged, graphql2.AlertStatusStatusClosed)
		if err != nil {
			return nil, err
		}

		var status alert.Status
		switch *args.NewStatus {
		case graphql2.AlertStatusStatusAcknowledged:
			status = alert.StatusActive
		case graphql2.AlertStatusStatusClosed:
			status = alert.StatusClosed
		}

		if global {
			updatedIDs, err = m.AlertStore.UpdateManyAlertStatusGlobal(ctx, status, args.AlertIDs)
		} else {
			updatedIDs, err = m.AlertStore.UpdateManyAlertStatusScoped(ctx, status, args.AlertIDs, nil, organizationID)
		}
		if err != nil {
			return nil, err
		}
	}

	if args.NoiseReason != nil {
		var err error
		if global {
			updatedIDs, err = m.AlertStore.UpdateManyAlertFeedbackGlobal(ctx, *args.NoiseReason, args.AlertIDs)
		} else {
			updatedIDs, err = m.AlertStore.UpdateManyAlertFeedbackScoped(ctx, *args.NoiseReason, args.AlertIDs, organizationID)
		}
		if err != nil {
			return nil, err
		}
	}

	if global {
		return m.AlertStore.FindManyGlobal(ctx, updatedIDs)
	}
	return m.AlertStore.FindManyScoped(ctx, updatedIDs, organizationID)
}

func (m *Mutation) UpdateAlertsByService(ctx context.Context, args graphql2.UpdateAlertsByServiceInput) (bool, error) {
	if err := requireServiceAlertAdministrator(ctx); err != nil {
		return false, err
	}
	organizationID, scopeErr := (*App)(m).rootReadScope(ctx, assignment.TargetTypeService, args.ServiceID)
	if scopeErr != nil {
		return false, scopeErr
	}

	var status alert.Status

	switch args.NewStatus {
	case graphql2.AlertStatusStatusAcknowledged:
		status = alert.StatusActive
	case graphql2.AlertStatusStatusClosed:
		status = alert.StatusClosed
	}

	err := m.AlertStore.UpdateStatusByServiceScoped(ctx, args.ServiceID, status, organizationID)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (a *Alert) Meta(ctx context.Context, alert *alert.Alert) ([]graphql2.AlertMetadata, error) {
	md, err := (*App)(a).FindOneAlertMetadata(ctx, alert.ID)
	if err != nil {
		return nil, err
	}
	var alertMeta []graphql2.AlertMetadata
	for k, v := range md {
		alertMeta = append(alertMeta, graphql2.AlertMetadata{Key: k, Value: v})
	}
	sort.Slice(alertMeta, func(i, j int) bool {
		return alertMeta[i].Key < alertMeta[j].Key
	})
	return alertMeta, nil
}

func (a *Alert) MetaValue(ctx context.Context, alert *alert.Alert, key string) (string, error) {
	md, err := (*App)(a).FindOneAlertMetadata(ctx, alert.ID)
	if err != nil {
		return "", err
	}

	return md[key], nil
}

// authorizeAlert protects derived fields even when a raw parent bypassed a
// materializer. The nil compatibility path does not touch the database.
func (a *App) authorizeAlert(ctx context.Context, id int) error {
	organizationID, err := a.alertTargetScope(ctx, id)
	if err != nil {
		return err
	}
	return a.AlertStore.CheckOrganization(ctx, a.DB, id, organizationID)
}

// currentAlertParent never trusts a caller-supplied ServiceID for human access.
func (a *App) currentAlertParent(ctx context.Context, raw *alert.Alert) (*alert.Alert, error) {
	organizationID, err := a.alertTargetScope(ctx, raw.ID)
	if err != nil {
		return nil, err
	}
	if organizationID == nil {
		return raw, nil
	}
	return a.AlertStore.FindOneScoped(ctx, raw.ID, organizationID)
}

func (a *App) authorizeAlertService(ctx context.Context, id uuid.UUID) error {
	organizationID, err := a.rootReadScope(ctx, assignment.TargetTypeService, id.String())
	if err != nil {
		return err
	}
	if organizationID == nil {
		return nil
	}
	_, err = a.ServiceStore.FindOne(ctx, id.String(), organizationID)
	return err
}
