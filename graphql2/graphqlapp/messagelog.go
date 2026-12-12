package graphqlapp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/nfymsg"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/search"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

type MessageLog App

func msgStatus(stat notification.Status) string {
	var str strings.Builder
	switch stat.State {
	case notification.StateBundled:
		str.WriteString("Bundled")
	case notification.StateUnknown:
		str.WriteString("Unknown")
	case notification.StateSending:
		str.WriteString("Sending")
	case notification.StatePending:
		str.WriteString("Pending")
	case notification.StateSent:
		str.WriteString("Sent")
	case notification.StateDelivered:
		str.WriteString("Delivered")
	case notification.StateRead:
		str.WriteString("Read")
	case notification.StateFailedTemp:
		str.WriteString("Failed (temporary)")
	case notification.StateFailedPerm:
		str.WriteString("Failed (permanent)")
	}
	if stat.Details != "" {
		str.WriteString(": ")
		str.WriteString(nfymsg.DiagnosticText(stat.Details))
	}
	return str.String()
}

type (
	MessageLogConnectionStats App
	TimeSeriesBucket          App
)

func (a *App) MessageLogConnectionStats() graphql2.MessageLogConnectionStatsResolver {
	return (*MessageLogConnectionStats)(a)
}

func (a *App) TimeSeriesBucket() graphql2.TimeSeriesBucketResolver {
	return (*TimeSeriesBucket)(a)
}

func (a *TimeSeriesBucket) Count(ctx context.Context, obj *graphql2.TimeSeriesBucket) (int, error) {
	return int(obj.Value), nil
}

func (q *MessageLogConnectionStats) TimeSeries(ctx context.Context, opts *notification.SearchOptions, input graphql2.TimeSeriesOptions) ([]graphql2.TimeSeriesBucket, error) {
	if err := authorizeMessageDiagnostics(ctx); err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &notification.SearchOptions{}
	}

	dur := input.BucketDuration.TimePart()
	dur += time.Duration(input.BucketDuration.Days()) * 24 * time.Hour
	dur += time.Duration(input.BucketDuration.MonthPart) * 30 * 24 * time.Hour
	dur += time.Duration(input.BucketDuration.YearPart) * 365 * 24 * time.Hour

	var origin time.Time
	if input.BucketOrigin != nil {
		origin = *input.BucketOrigin
	}

	buckets, err := q.NotificationStore.TimeSeries(ctx, notification.TimeSeriesOpts{
		SearchOptions:      *opts,
		TimeSeriesInterval: dur,
		TimeSeriesOrigin:   origin,
	})
	if err != nil {
		return nil, err
	}

	out := make([]graphql2.TimeSeriesBucket, len(buckets))
	for i, b := range buckets {
		out[i] = graphql2.TimeSeriesBucket{
			Start: b.Start,
			End:   b.End,
			Value: float64(b.Count),
		}
	}

	return out, nil
}

func msgTypeFriendlyName(msgType gadb.EnumOutgoingMessagesType) string {
	switch msgType {
	case gadb.EnumOutgoingMessagesTypeAlertNotification:
		return "Alert"
	case gadb.EnumOutgoingMessagesTypeAlertNotificationBundle:
		return "Alert Bundle"
	case gadb.EnumOutgoingMessagesTypeAlertStatusUpdate:
		return "Status Update"
	case gadb.EnumOutgoingMessagesTypeScheduleOnCallNotification:
		return "On-Call Notification"
	case gadb.EnumOutgoingMessagesTypeSignalMessage:
		return "Signal Message (retired)"
	case gadb.EnumOutgoingMessagesTypeAlertStatusUpdateBundle:
		return "Status Bundle" // deprecated
	case gadb.EnumOutgoingMessagesTypeTestNotification:
		return "Test Message"
	case gadb.EnumOutgoingMessagesTypeVerificationMessage:
		return "Verification Code"
	}

	return fmt.Sprintf("Unknown: %s", msgType)
}

func authorizeMessageDiagnostics(ctx context.Context) error {
	if ctx != nil && permission.System(ctx) {
		// Apply the same check for conflicting Human identity as GraphQL admission.
		_, err := humanOperationAdmission(ctx)
		return err
	}
	authority, err := executioncontext.CheckHumanAuthority(ctx)
	if err != nil {
		return err
	}
	if !authority.Privileges().PlatformAdmin() {
		return permission.NewAccessDenied("PlatformAdmin authority is required for message diagnostics")
	}
	return nil
}

func (q *Query) MessageLogs(ctx context.Context, opts *graphql2.MessageLogSearchOptions) (conn *graphql2.MessageLogConnection, err error) {
	if err := authorizeMessageDiagnostics(ctx); err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &graphql2.MessageLogSearchOptions{}
	}
	searchOpts := notification.SearchOptions{IncludeAlertEvidence: true}
	if opts.Search != nil {
		searchOpts.Search = *opts.Search
	}
	searchOpts.Omit = opts.Omit
	if opts.After != nil && *opts.After != "" {
		if err := search.ParseCursor(*opts.After, &searchOpts); err != nil {
			return nil, validation.NewFieldError("Cursor", "invalid MessageLog cursor; restart from the first page")
		}
		if err := searchOpts.After.Validate(); err != nil {
			return nil, err
		}
	}
	if opts.First != nil {
		err := validate.Range("First", *opts.First, 0, 100)
		if err != nil {
			return nil, err
		}
		searchOpts.Limit = *opts.First
	}
	if opts.CreatedAfter != nil {
		searchOpts.CreatedAfter = *opts.CreatedAfter
	}
	if opts.CreatedBefore != nil {
		searchOpts.CreatedBefore = *opts.CreatedBefore
	}
	if searchOpts.Limit == 0 {
		searchOpts.Limit = 50
	}
	// Platform diagnostics use the global live Service projection.
	pageOpts := searchOpts
	pageOpts.Limit++
	logs, err := q.NotificationStore.Search(ctx, &pageOpts)
	if err != nil {
		return nil, err
	}

	hasNextPage := len(logs) > searchOpts.Limit
	conn = new(graphql2.MessageLogConnection)
	conn.PageInfo = &graphql2.PageInfo{
		HasNextPage: hasNextPage,
	}

	if hasNextPage {
		logs = logs[:searchOpts.Limit]
		pageOpts.After = logs[len(logs)-1].Cursor()
		cur, err := search.Cursor(pageOpts)
		if err != nil {
			return conn, err
		}
		conn.PageInfo.EndCursor = &cur
	}

	for _, _log := range logs {
		log := _log
		var dest gadb.DestV1
		switch {
		case log.HasAlertNotificationEvidence:
			dest.Type = log.EvidenceProvider
		case log.ContactMethodID != uuid.Nil:
			dest.Type, err = q.CMStore.DiagnosticTypeByID(ctx, q.DB, log.ContactMethodID)
			if err != nil {
				return nil, fmt.Errorf("lookup contact method %s: %w", log.ContactMethodID, err)
			}

		case log.ChannelID != uuid.Nil:
			dest, err = q.NCStore.FindDestByID(ctx, q.DB, log.ChannelID)
			if err != nil {
				return nil, fmt.Errorf("lookup notification channel %s: %w", log.ChannelID, err)
			}
		}

		dm := graphql2.DebugMessage{
			ID:                           log.ID,
			CreatedAt:                    log.CreatedAt,
			UpdatedAt:                    log.LastStatusAt,
			Type:                         msgTypeFriendlyName(log.MessageType),
			Status:                       msgStatus(notification.Status{State: log.LastStatus, Details: log.StatusDetails}),
			HasAlertNotificationEvidence: log.HasAlertNotificationEvidence,
			RetryCount:                   log.RetryCount,
			SentAt:                       log.SentAt,
		}
		if dest.Type != "" {
			dm.Destination = dest.Type
		}

		if log.UserID != "" {
			dm.UserID = &log.UserID
		}
		if log.UserName != "" {
			dm.UserName = &log.UserName
		}
		if log.SrcValue != "" {
			dm.Source = &log.SrcValue
		}
		if log.ServiceID != "" {
			dm.ServiceID = &log.ServiceID
		}
		if log.ServiceName != "" {
			dm.ServiceName = &log.ServiceName
		}
		if log.AlertID != 0 {
			dm.AlertID = &log.AlertID
		}
		if log.ProviderMsgID != nil {
			dm.ProviderID = &log.ProviderMsgID.ExternalID
		}
		if log.HasAlertNotificationEvidence {
			dm.Source = nil
			dm.ProviderID = nil
			if log.DeliveryAccepted {
				dm.Status = "Accepted"
			} else if log.LastStatus == notification.StateFailedPerm {
				dm.Status = "Failed"
			}
		}

		conn.Nodes = append(conn.Nodes, dm)
	}
	searchOpts.After = nil // Statistics describe the full filtered time window.
	conn.Stats = &searchOpts

	return conn, nil
}

func (q *Query) DebugMessages(ctx context.Context, input *graphql2.DebugMessagesInput) ([]graphql2.DebugMessage, error) {
	if input == nil {
		input = &graphql2.DebugMessagesInput{}
	}
	first := input.First
	if first != nil && *first > 100 {
		limit := 100
		first = &limit
	}
	conn, err := q.MessageLogs(ctx, &graphql2.MessageLogSearchOptions{
		CreatedBefore: input.CreatedBefore,
		CreatedAfter:  input.CreatedAfter,
		First:         first,
	})
	if err != nil {
		return nil, err
	}

	return conn.Nodes, nil
}
