package notification

import (
	"context"
	"database/sql"
	"text/template"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/search"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

type MessageLog struct {
	ID           string
	CreatedAt    time.Time
	LastStatusAt time.Time
	MessageType  gadb.EnumOutgoingMessagesType

	LastStatus    State
	StatusDetails string
	SrcValue      string

	AlertID       int
	ProviderMsgID *ProviderMessageID

	UserID   string
	UserName string

	ContactMethodID uuid.UUID

	ChannelID uuid.UUID

	ServiceID   string
	ServiceName string

	SentAt     *time.Time
	RetryCount int

	HasAlertNotificationEvidence bool
	EvidenceProvider             string
	DeliveryAccepted             bool

	sortAt *time.Time
}

// Cursor returns the complete database sort position of this row.
func (l MessageLog) Cursor() *SearchCursor {
	pending := l.LastStatus == StatePending
	return &SearchCursor{ID: l.ID, CreatedAt: &l.CreatedAt, Pending: &pending, SortAt: l.sortAt}
}

// SearchOptions allow filtering and paginating the list of messages.
type SearchOptions struct {
	// OrganizationID scopes the optional live Service projection for ordinary
	// authenticated-human requests. Its zero value preserves the existing
	// trusted/internal compatibility path.
	OrganizationID uuid.UUID `json:"-"`

	IncludeAlertEvidence bool `json:"-"`

	Search string        `json:"s,omitempty"`
	After  *SearchCursor `json:"a,omitempty"`

	CreatedAfter  time.Time `json:"ca,omitempty"`
	CreatedBefore time.Time `json:"cb,omitempty"`

	// Omit specifies a list of message IDs to exclude from the results
	Omit []string `json:"o,omitempty"`

	Limit int `json:"-"`
}

// SearchCursor is used to indicate a position in a paginated list.
type SearchCursor struct {
	ID        string     `json:"i"`
	CreatedAt *time.Time `json:"n"`
	Pending   *bool      `json:"p"`
	SortAt    *time.Time `json:"t"` // nil represents SQL NULL
}

// Validate also rejects legacy cursors, which had no pending sort key.
func (c *SearchCursor) Validate() error {
	if c != nil && c.Pending != nil && c.CreatedAt != nil && uuid.Validate(c.ID) == nil {
		return nil
	}
	return validation.NewFieldError("Cursor", "invalid MessageLog cursor; restart from the first page")
}

var searchTemplate = template.Must(template.New("search").Funcs(search.Helpers()).Parse(`
	{{if .TimeSeries}}
	SELECT
		(trunc((extract('epoch' from log_key.created_at)-:timeSeriesOrigin)/:timeSeriesInterval))::bigint AS bucket,
		count(*)
	{{else}}
	SELECT
		om.id, log_key.created_at,
		{{if .IncludeAlertEvidence}}
			CASE WHEN n.id IS NULL THEN om.last_status_at
				ELSE coalesce(delivery.observed_at, delivery.started_at, n.created_at) END,
		{{else}}
			om.last_status_at,
		{{end}}
		{{if .IncludeAlertEvidence}}
			CASE
				WHEN n.is_bundle THEN 'alert_notification_bundle'
				WHEN n.id IS NOT NULL THEN 'alert_notification'
				ELSE om.message_type
			END,
		{{else}}
			om.message_type,
		{{end}}
		{{if .IncludeAlertEvidence}}
			CASE WHEN n.id IS NULL THEN om.last_status ELSE delivery.status END,
			CASE WHEN n.id IS NULL THEN om.status_details ELSE '' END,
			CASE WHEN om.response_bundle_organization_id IS NULL AND n.id IS NULL THEN om.src_value END,
			om.alert_id,
			CASE WHEN om.response_bundle_organization_id IS NULL AND n.id IS NULL THEN om.provider_msg_id END,
		{{else}}
			om.last_status, om.status_details,
			om.src_value, om.alert_id, om.provider_msg_id,
		{{end}}
		u.id, u.name, om.contact_method_id, om.channel_id,
		{{if .OrganizationScoped}}
			CASE WHEN s.organization_id = :organizationID THEN s.id END,
			CASE WHEN s.organization_id = :organizationID THEN s.name END,
		{{else}}
			om.service_id, s.name,
		{{end}}
		{{if .IncludeAlertEvidence}}
			CASE WHEN n.id IS NULL THEN om.sent_at ELSE n.first_accepted_at END,
			CASE WHEN n.id IS NULL THEN om.retry_count ELSE greatest(0, coalesce(delivery.attempt_count, 0) - 1) END,
		{{else}}
			om.sent_at, om.retry_count,
		{{end}}
		sort_key.status_at,
		{{if .IncludeAlertEvidence}} n.id IS NOT NULL, coalesce(n.provider, '') {{else}} false, '' {{end}}
	{{end}}
	{{if .IncludeAlertEvidence}}
	FROM (
		SELECT id, created_at, last_status_at, message_type, last_status, status_details, src_value,
		       alert_id, provider_msg_id, user_id, contact_method_id, channel_id, service_id, sent_at, retry_count,
		       response_bundle_organization_id
		FROM outgoing_messages
		UNION ALL
		SELECT n.id, n.created_at, n.created_at,
		       (CASE WHEN n.is_bundle THEN 'alert_notification_bundle' ELSE 'alert_notification' END)::enum_outgoing_messages_type,
		       'sending'::enum_outgoing_messages_status,
		       '', NULL, NULL, NULL, n.user_id, NULL, NULL, NULL, n.first_accepted_at, 0, n.organization_id
		FROM logical_alert_notifications n
		WHERE NOT EXISTS (SELECT FROM outgoing_messages m WHERE m.id = n.id)
	) om
	LEFT JOIN logical_alert_notifications n ON n.id = om.id
	{{if not .TimeSeries}}
	LEFT JOIN LATERAL (
		SELECT event.status, event.observed_at, d.started_at, count(*) OVER () AS attempt_count
		FROM alert_notification_delivery_attempts d
		LEFT JOIN LATERAL (
			-- A terminal failure supersedes acceptance of this attempt. A
			-- delivered or read receipt survives a stale failed or sent receipt.
			SELECT status, observed_at
			FROM alert_notification_delivery_status_events
			WHERE attempt_id = d.id
			ORDER BY CASE status
				WHEN 'read' THEN 1 WHEN 'delivered' THEN 2 WHEN 'failed' THEN 3
				WHEN 'sent' THEN 4 WHEN 'queued_remotely' THEN 5 END
			LIMIT 1
		) event ON true
		WHERE d.notification_id = n.id
		-- A confirmed delivery on any attempt establishes delivery. A
		-- notification with pending evidence on another attempt stays unknown
		-- if the other attempts failed.
		ORDER BY CASE event.status
			WHEN 'read' THEN 1 WHEN 'delivered' THEN 2 WHEN 'sent' THEN 3
			WHEN 'queued_remotely' THEN 4 WHEN 'failed' THEN 6 ELSE 5 END,
			d.started_at DESC, d.id
		LIMIT 1
	) delivery ON true
	{{end}}
	{{else}}
	FROM outgoing_messages om
	{{end}}
	LEFT JOIN users u ON om.user_id = u.id
	LEFT JOIN services s ON om.service_id = s.id
	LEFT JOIN user_contact_methods cm ON om.contact_method_id = cm.id
	LEFT JOIN notification_channels nc ON om.channel_id = nc.id
	CROSS JOIN LATERAL (
		SELECT {{if .IncludeAlertEvidence}}coalesce(n.created_at, om.created_at){{else}}om.created_at{{end}} AS created_at
	) log_key
	{{if not .TimeSeries}}
	CROSS JOIN LATERAL (
		SELECT
		{{if .IncludeAlertEvidence}}
			n.id IS NULL AND om.last_status = 'pending' AS pending,
			CASE WHEN n.id IS NULL THEN coalesce(om.sent_at, om.last_status_at)
				ELSE coalesce(n.first_accepted_at, delivery.observed_at, delivery.started_at, n.created_at) END AS status_at
		{{else}}
			om.last_status = 'pending' AS pending, coalesce(om.sent_at, om.last_status_at) AS status_at
		{{end}}
	) sort_key
	{{end}}
	WHERE true
	{{if .Omit}}
		AND NOT om.id = any(:omit)
	{{end}}
	{{if not .CreatedAfter.IsZero}}
		AND log_key.created_at >= :createdAfter
	{{end}}
	{{if not .CreatedBefore.IsZero}}
		AND log_key.created_at < :createdBefore
	{{end}}
	{{if .Search}}
		AND (
			{{orderedPrefixSearch "search" "u.name"}} OR {{contains "search" "u.name"}}
			OR
			{{orderedPrefixSearch "search" "s.name"}} OR {{contains "search" "s.name"}}
			OR
				nc.name ILIKE '%' || :search || '%'
			OR
				lower(cm.type::text) = lower(:search)
			OR
				lower(nc.type::text) = lower(:search)
			{{if .IncludeAlertEvidence}}
			OR (n.provider = 'builtin-twilio-sms' AND lower(:search) = 'sms')
			OR (n.provider = 'builtin-twilio-voice' AND lower(:search) = 'voice')
			OR EXISTS (
				SELECT FROM logical_alert_notification_members member
				JOIN services svc ON svc.id = member.service_id
				WHERE member.notification_id = n.id
				  AND ({{orderedPrefixSearch "search" "svc.name"}} OR {{contains "search" "svc.name"}})
			)
			{{end}}
		)
	{{end}}
	{{if and (not .TimeSeries) .After}}
		AND (
			sort_key.pending < :cursorPending
			OR (sort_key.pending = :cursorPending AND (
				sort_key.status_at < :cursorSortAt
				OR (CAST(:cursorSortAt AS timestamptz) IS NULL AND sort_key.status_at IS NOT NULL)
				OR (sort_key.status_at IS NOT DISTINCT FROM :cursorSortAt AND (
					log_key.created_at < :cursorCreatedAt
					OR (log_key.created_at = :cursorCreatedAt AND om.id > :cursorID)
				))
			))
		)
	{{end}}
		AND om.last_status != 'bundled'
	{{if .TimeSeries}}
	GROUP BY bucket
	{{else}}
ORDER BY sort_key.pending DESC, sort_key.status_at DESC NULLS FIRST, log_key.created_at DESC, om.id ASC
	LIMIT {{.Limit}}
	{{end}}
`))

type renderData struct {
	SearchOptions

	TimeSeries         bool
	TimeSeriesOrigin   time.Time
	TimeSeriesInterval time.Duration
}

func (opts renderData) OrganizationScoped() bool { return opts.OrganizationID != uuid.Nil }

func (opts renderData) Normalize() (*renderData, error) {
	if opts.Limit == 0 {
		opts.Limit = 50
	}

	err := validate.Many(
		validate.Search("Search", opts.Search),
		// should be 1 more than the expected limit
		validate.Range("Limit", opts.Limit, 0, 101),
		validate.ManyUUID("Omit", opts.Omit, 50),
	)
	if err != nil {
		return nil, err
	}

	if opts.TimeSeries {
		opts.TimeSeriesInterval = opts.TimeSeriesInterval.Truncate(time.Second)
		if opts.CreatedBefore.IsZero() {
			return nil, validation.NewFieldError("CreatedBefore", "required for time series queries")
		}
		if opts.CreatedAfter.IsZero() {
			return nil, validation.NewFieldError("CreatedAfter", "required for time series queries")
		}

		diff := opts.CreatedBefore.Sub(opts.CreatedAfter)
		minInterval := diff/1000 + 1
		minInterval = minInterval.Truncate(time.Minute)
		err = validate.Duration("TimeSeriesInterval", opts.TimeSeriesInterval, minInterval, time.Hour*24*365)
	} else if opts.After != nil {
		err = opts.After.Validate()
	}
	if err != nil {
		return nil, err
	}

	return &opts, err
}

func (opts renderData) QueryArgs() []sql.NamedArg {
	args := []sql.NamedArg{
		sql.Named("organizationID", opts.OrganizationID),
		sql.Named("search", opts.Search),
		sql.Named("createdAfter", opts.CreatedAfter),
		sql.Named("createdBefore", opts.CreatedBefore),
		sql.Named("omit", sqlutil.UUIDArray(opts.Omit)),
		sql.Named("timeSeriesOrigin", opts.TimeSeriesOrigin.Unix()),
		sql.Named("timeSeriesInterval", int(opts.TimeSeriesInterval.Seconds())),
	}
	if opts.After != nil && !opts.TimeSeries {
		args = append(args,
			sql.Named("cursorPending", opts.After.Pending),
			sql.Named("cursorSortAt", opts.After.SortAt),
			sql.Named("cursorCreatedAt", opts.After.CreatedAt),
			sql.Named("cursorID", opts.After.ID),
		)
	}
	return args
}

type TimeSeriesOpts struct {
	SearchOptions
	TimeSeriesOrigin   time.Time
	TimeSeriesInterval time.Duration
}
type TimeSeriesBucket struct {
	Start time.Time
	End   time.Time
	Count int
}

// TimeSeries returns a list of time series buckets for the given search options.
func (s *Store) TimeSeries(ctx context.Context, opts TimeSeriesOpts) ([]TimeSeriesBucket, error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.Admin)
	if err != nil {
		return nil, err
	}

	data := &renderData{
		SearchOptions:      opts.SearchOptions,
		TimeSeries:         true,
		TimeSeriesOrigin:   opts.TimeSeriesOrigin,
		TimeSeriesInterval: opts.TimeSeriesInterval,
	}
	data, err = data.Normalize()
	if err != nil {
		return nil, err
	}

	query, args, err := search.RenderQuery(ctx, searchTemplate, data)
	if err != nil {
		return nil, errors.Wrap(err, "render query")
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := make(map[int]int)
	for rows.Next() {
		var index, count int
		err := rows.Scan(&index, &count)
		if err != nil {
			return nil, err
		}

		counts[index] = count
	}

	return makeTimeSeries(data.CreatedAfter, data.CreatedBefore, data.TimeSeriesOrigin, data.TimeSeriesInterval, counts), nil
}

func timeToIndex(origin time.Time, interval time.Duration, t time.Time) int {
	return int(t.Sub(origin) / interval)
}

func makeTimeSeries(start, end, origin time.Time, duration time.Duration, counts map[int]int) []TimeSeriesBucket {
	var buckets []TimeSeriesBucket
	for t := start; t.Before(end); t = t.Add(duration) {
		var b TimeSeriesBucket
		b.Start = t
		b.End = t.Add(duration)
		b.Count = counts[timeToIndex(origin, duration, t)]
		buckets = append(buckets, b)
	}

	return buckets
}

func (s *Store) Search(ctx context.Context, opts *SearchOptions) ([]MessageLog, error) {
	if opts == nil {
		opts = &SearchOptions{}
	}

	err := permission.LimitCheckAny(ctx, permission.System, permission.Admin)
	if err != nil {
		return nil, err
	}

	data := &renderData{SearchOptions: *opts}
	data, err = data.Normalize()
	if err != nil {
		return nil, err
	}

	query, args, err := search.RenderQuery(ctx, searchTemplate, data)
	if err != nil {
		return nil, errors.Wrap(err, "render query")
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []MessageLog
	for rows.Next() {
		var l MessageLog
		var alertID sql.NullInt64
		var retryCount sql.NullInt32
		var chanID sqlutil.NullUUID
		var serviceID, svcName sql.NullString
		var srcValue sql.NullString
		var userID, userName sql.NullString
		var cmID uuid.NullUUID
		var providerID sql.NullString
		var lastStatusAt, sentAt, sortAt sql.NullTime
		var lastStatus gadb.NullEnumOutgoingMessagesStatus
		err = rows.Scan(
			&l.ID,
			&l.CreatedAt,
			&lastStatusAt,
			&l.MessageType,
			&lastStatus,
			&l.StatusDetails,
			&srcValue,
			&alertID,
			&providerID,
			&userID,
			&userName,
			&cmID,
			&chanID,
			&serviceID,
			&svcName,
			&sentAt,
			&retryCount,
			&sortAt,
			&l.HasAlertNotificationEvidence,
			&l.EvidenceProvider,
		)
		if err != nil {
			return nil, err
		}

		// set all the nullable fields
		if providerID.String != "" {
			pm, err := gadb.ParseProviderMessageID(providerID.String)
			if err != nil {
				return nil, err
			}
			l.ProviderMsgID = &pm
		}
		l.AlertID = int(alertID.Int64)
		l.ChannelID = chanID.UUID
		l.ServiceID = serviceID.String
		l.ServiceName = svcName.String
		l.SrcValue = srcValue.String
		l.UserID = userID.String
		l.UserName = userName.String
		l.ContactMethodID = cmID.UUID
		l.LastStatusAt = lastStatusAt.Time
		if sentAt.Valid {
			l.SentAt = &sentAt.Time
		}
		if sortAt.Valid {
			l.sortAt = &sortAt.Time
		}
		l.RetryCount = int(retryCount.Int32)

		if l.HasAlertNotificationEvidence && !lastStatus.Valid {
			l.LastStatus = StateUnknown
		} else {
			l.LastStatus, err = messageStateFromStatus(lastStatus.EnumOutgoingMessagesStatus, false)
			if err != nil {
				return nil, err
			}
			if l.HasAlertNotificationEvidence && lastStatus.EnumOutgoingMessagesStatus == gadb.EnumOutgoingMessagesStatusQueuedRemotely {
				l.DeliveryAccepted = true
			}
		}

		result = append(result, l)
	}

	return result, rows.Err()
}
