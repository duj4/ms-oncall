package service

import (
	"context"
	"database/sql"
	"strings"
	"text/template"

	"github.com/google/uuid"
	"github.com/target/goalert/config"
	"github.com/target/goalert/label"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/search"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation/validate"

	"github.com/pkg/errors"
)

// SearchOptions contains criteria for filtering and sorting services.
type SearchOptions struct {
	// OrganizationID is a server-controlled filtering dimension. Its zero value
	// preserves the existing trusted/internal compatibility path.
	OrganizationID uuid.UUID `json:"-"`

	// Search is matched case-insensitive against the service name and description.
	Search string `json:"s,omitempty"`

	// FavoritesUserID specifies the UserID whose favorite services want to be displayed.
	FavoritesUserID string `json:"u,omitempty"`

	// FavoritesOnly controls filtering the results to those marked as favorites by FavoritesUserID.
	FavoritesOnly bool `json:"o,omitempty"`

	// Omit specifies a list of service IDs to exclude from the results.
	Omit []string `json:"m,omitempty"`

	// Only lookup the service IDs present in the request.
	Only []string `json:"n,omitempty"`

	// FavoritesFirst indicates that services marked as favorite (by FavoritesUserID) should be returned first (before any non-favorites).
	FavoritesFirst bool `json:"f,omitempty"`

	// Limit will limit the number of results.
	Limit int `json:"-"`

	// AfterID is the Service ID of the last eligible result on the previous page.
	AfterID string
}

var searchTemplate = template.Must(template.New("search").Funcs(search.Helpers()).Parse(`
	WITH eligible AS NOT MATERIALIZED (
		SELECT
			svc.id, svc.organization_id, svc.name, svc.description, svc.escalation_policy_id,
			fav IS DISTINCT FROM NULL AS is_favorite, svc.maintenance_expires_at
		FROM services svc
		{{if not .FavoritesOnly}}LEFT {{end}}JOIN user_favorites fav ON svc.id = fav.tgt_service_id AND {{if .FavoritesUserID}}fav.user_id = :favUserID{{else}}false{{end}}
		WHERE true
		{{if .OrganizationScoped}}
			AND svc.organization_id = :organizationID
		{{end}}
		{{if .Omit}}
			AND NOT svc.id = ANY(:omit)
		{{end}}
		{{if .Only}}
			AND svc.id = ANY(:only)
		{{end}}
		{{if .LabelKey}}
			AND {{if .LabelNegate}}NOT {{end}}EXISTS (
				SELECT FROM labels l WHERE l.tgt_service_id = svc.id AND l.key = :labelKey
				{{if ne .LabelValue "*"}}AND l.value = :labelValue{{end}}
			)
		{{else if .Search}}
			AND ({{orderedPrefixSearch "search" "svc.name"}} OR {{contains "search" "svc.description"}} OR {{contains "search" "svc.name"}})
		{{end}}
	)
	SELECT svc.*
	FROM eligible svc
	{{if .AfterID}}
		JOIN eligible anchor ON anchor.id = :afterID
		WHERE ({{if .FavoritesFirst}}NOT svc.is_favorite, {{end}}lower(svc.name), svc.id) >
		      ({{if .FavoritesFirst}}NOT anchor.is_favorite, {{end}}lower(anchor.name), anchor.id)
	{{end}}
	ORDER BY {{if .FavoritesFirst}}NOT svc.is_favorite, {{end}}lower(svc.name), svc.id
	LIMIT {{.Limit}}
`))

type renderData SearchOptions

func (opts renderData) OrganizationScoped() bool { return opts.OrganizationID != uuid.Nil }

func (opts renderData) LabelKey() string {
	searchStr := opts.Search
	idx := strings.IndexByte(searchStr, '=')
	if idx == -1 {
		return ""
	}
	return strings.TrimSuffix(searchStr[:idx], "!") // if `!=`` is used
}
func (opts renderData) LabelValue() string {
	searchStr := opts.Search
	idx := strings.IndexByte(searchStr, '=')
	if idx == -1 {
		return ""
	}
	val := searchStr[idx+1:]
	if val == "" {
		return "*"
	}
	return val
}
func (opts renderData) LabelNegate() bool {
	idx := strings.IndexByte(opts.Search, '=')
	if idx < 1 {
		return false
	}

	return opts.Search[idx-1] == '!'
}

// ValidateLabelPolicy rejects explicit Label predicates, including predicates
// restored from pagination state, before rendering or executing a query.
func (opts SearchOptions) ValidateLabelPolicy() error {
	if config.LabelsDisabled() && renderData(opts).LabelKey() != "" {
		return label.ErrDisabled
	}
	return nil
}

func (opts renderData) Normalize() (*renderData, error) {
	if err := SearchOptions(opts).ValidateLabelPolicy(); err != nil {
		return nil, err
	}

	if opts.Limit == 0 {
		opts.Limit = search.DefaultMaxResults
	}

	err := validate.Many(
		validate.Search("Search", opts.Search),
		validate.Range("Limit", opts.Limit, 0, search.MaxResults),
		validate.ManyUUID("Omit", opts.Omit, 50),
		validate.ManyUUID("Only", opts.Only, 50),
	)
	if opts.AfterID != "" {
		err = validate.Many(err, validate.UUID("AfterID", opts.AfterID))
	}
	if opts.FavoritesOnly || opts.FavoritesFirst || opts.FavoritesUserID != "" {
		err = validate.Many(err, validate.UUID("FavoritesUserID", opts.FavoritesUserID))
	}
	if err != nil {
		return nil, err
	}
	if opts.LabelKey() != "" {
		err = validate.Search("LabelKey", opts.LabelKey())
		if opts.LabelValue() != "*" {
			err = validate.Many(err,
				validate.LabelValue("LabelValue", opts.LabelValue()),
			)
		}
	}
	if err != nil {
		return nil, err
	}

	return &opts, nil
}

func (opts renderData) QueryArgs() []sql.NamedArg {
	return []sql.NamedArg{
		sql.Named("organizationID", opts.OrganizationID),
		sql.Named("favUserID", opts.FavoritesUserID),
		sql.Named("labelKey", opts.LabelKey()),
		sql.Named("labelValue", opts.LabelValue()),
		sql.Named("search", opts.Search),
		sql.Named("afterID", opts.AfterID),
		sql.Named("omit", sqlutil.UUIDArray(opts.Omit)),
		sql.Named("only", sqlutil.UUIDArray(opts.Only)),
	}
}

// Search will return a list of matching services and the total number of matches available.
func (s *Store) Search(ctx context.Context, opts *SearchOptions) ([]Service, error) {
	if opts == nil {
		opts = &SearchOptions{}
	}

	userCheck := permission.User
	if opts.FavoritesUserID != "" {
		userCheck = permission.MatchUser(opts.FavoritesUserID)
	}

	err := permission.LimitCheckAny(ctx, permission.System, userCheck)
	if err != nil {
		return nil, err
	}

	data, err := (*renderData)(opts).Normalize()
	if err != nil {
		return nil, err
	}

	query, args, err := search.RenderQuery(ctx, searchTemplate, data)
	if err != nil {
		return nil, errors.Wrap(err, "render query")
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []Service
	for rows.Next() {
		var s Service
		var maintExpiresAt sql.NullTime
		err = rows.Scan(&s.ID, &s.OrganizationID, &s.Name, &s.Description, &s.EscalationPolicyID, &s.isUserFavorite, &maintExpiresAt)
		if err != nil {
			return nil, err
		}
		s.MaintenanceExpiresAt = maintExpiresAt.Time

		result = append(result, s)
	}

	return result, rows.Err()
}
