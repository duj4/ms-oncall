package graphqlapp

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/target/goalert/engine/schedulemanager"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/oncalldirectory"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/util"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation"
)

const directoryCursorPurpose = "ms-oncall/directory-cursor/v1:"

type directoryPageCursor struct {
	Scope string
	Name  string
	Key   string
	At    time.Time
}

func directoryPageSize(first *int) (int, error) {
	if first == nil {
		return 25, nil
	}
	if *first < 1 || *first > 50 {
		return 0, validation.NewFieldError("first", "choose a page size from 1 to 50")
	}
	return *first, nil
}

func loadDirectoryCursor(signer DeletionCursorSigner, encoded *string, scope string, now time.Time) (directoryPageCursor, error) {
	result := directoryPageCursor{Scope: scope, At: now}
	if encoded == nil {
		return result, nil
	}
	invalid := validation.NewFieldError("after", "directory page has expired or changed")
	if signer == nil || len(*encoded) > 4096 {
		return result, invalid
	}
	payload, sig, found := strings.Cut(*encoded, ".")
	if !found {
		return result, invalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return result, invalid
	}
	signature, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return result, invalid
	}
	valid, _ := signer.Verify(append([]byte(directoryCursorPurpose), raw...), signature)
	if !valid || json.Unmarshal(raw, &result) != nil ||
		result.Scope != scope || result.Key == "" || now.Sub(result.At) > 5*time.Minute || result.At.After(now.Add(10*time.Second)) {
		return result, invalid
	}
	return result, nil
}

func encodeDirectoryCursor(signer DeletionCursorSigner, cursor directoryPageCursor) (*string, error) {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return nil, directoryUnavailable
	}
	if signer == nil {
		return nil, directoryUnavailable
	}
	signature, err := signer.Sign(append([]byte(directoryCursorPurpose), raw...))
	if err != nil || len(signature) == 0 {
		return nil, directoryUnavailable
	}
	value := base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(signature)
	return &value, nil
}

func allowDirectoryProjection(ctx context.Context, tx *sql.Tx) (graphql2.OnCallDirectoryPlatformSettings, error) {
	actor, err := directoryActor(ctx, tx, false)
	if err != nil {
		return graphql2.OnCallDirectoryPlatformSettings{}, err
	}
	if actor.Classification != organization.ClassificationNormal && actor.UserRole != permission.RoleAdmin {
		return graphql2.OnCallDirectoryPlatformSettings{}, permission.NewAccessDenied("Directory access is unavailable")
	}
	settings, err := loadDirectoryPlatform(ctx, tx, "")
	if err != nil {
		return settings, err
	}
	if !settings.Enabled {
		return settings, permission.NewAccessDenied("Directory access is unavailable")
	}
	return settings, nil
}

func (q *Query) OnCallDirectoryOrganizations(ctx context.Context, search string, first *int, after *string) (*graphql2.OnCallDirectoryOrganizations, error) {
	search = strings.TrimSpace(search)
	if !utf8.ValidString(search) || utf8.RuneCountInString(search) > 128 || strings.ContainsRune(search, 0) {
		return nil, validation.NewFieldError("search", "directory search is invalid")
	}
	limit, err := directoryPageSize(first)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := directoryReadTx(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "directory organization discovery", tx)
	if _, err := allowDirectoryProjection(ctx, tx); err != nil {
		return nil, err
	}
	now := time.Now()
	cursor, err := loadDirectoryCursor(q.PreviewSigner, after, "search:"+search, now)
	if err != nil {
		return nil, err
	}
	lastID := uuid.Nil
	if cursor.Key != "" {
		lastID, err = uuid.Parse(cursor.Key)
		if err != nil {
			return nil, directoryUnavailable
		}
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT d.locator, o.display_name
		  FROM on_call_directory_organizations d
		  JOIN normal_organizations n ON n.organization_id=d.organization_id
		  JOIN organizations o ON o.id=n.organization_id AND o.classification=n.organization_classification
		 WHERE d.enabled AND position(lower($1) IN lower(o.display_name)) > 0
		   AND ($2 = '' OR (lower(o.display_name) COLLATE "C", d.locator) > (lower($2) COLLATE "C", $3))
		 ORDER BY lower(o.display_name) COLLATE "C", d.locator LIMIT $4`, search, cursor.Name, lastID, limit+1)
	if err != nil {
		return nil, directoryUnavailable
	}
	defer rows.Close()
	out := graphql2.OnCallDirectoryOrganizations{Organizations: []graphql2.OnCallDirectoryOrganization{}}
	for rows.Next() {
		var org graphql2.OnCallDirectoryOrganization
		if err := rows.Scan(&org.Locator, &org.DisplayName); err != nil {
			return nil, directoryUnavailable
		}
		out.Organizations = append(out.Organizations, org)
	}
	if rows.Err() != nil || tx.Commit() != nil {
		return nil, directoryUnavailable
	}
	if len(out.Organizations) > limit {
		out.Organizations = out.Organizations[:limit]
		last := out.Organizations[limit-1]
		cursor.Key, cursor.Name = last.Locator, last.DisplayName
		out.NextCursor, err = encodeDirectoryCursor(q.PreviewSigner, cursor)
		if err != nil {
			return nil, err
		}
	}
	return &out, nil
}

type directoryInterval struct {
	start     time.Time
	end       time.Time
	now       bool
	confirmed bool
}

func directoryMergeIntervals(intervals []directoryInterval) []directoryInterval {
	slices.SortFunc(intervals, func(a, b directoryInterval) int { return a.start.Compare(b.start) })
	merged := make([]directoryInterval, 0, len(intervals))
	lastKnown := -1
	for _, span := range intervals {
		if span.end.IsZero() {
			// Keep an undetermined end visible without using it to join
			// intervals or interrupt the coalescence of known ranges.
			merged = append(merged, span)
			continue
		}
		if lastKnown < 0 || span.start.After(merged[lastKnown].end) {
			lastKnown = len(merged)
			merged = append(merged, span)
			continue
		}
		last := &merged[lastKnown]
		last.now = last.now || span.now
		if last.start.Equal(span.start) {
			last.confirmed = last.confirmed || span.confirmed
		}
		if span.end.After(last.end) {
			last.end = span.end
		}
	}
	return merged
}

func (q *Query) directoryShifts(ctx context.Context, tx *sql.Tx, org uuid.UUID, dayStart, asOf, until time.Time) (map[string][]directoryInterval, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT s.id FROM on_call_directory_schedules p
		JOIN schedules s ON s.id=p.schedule_id AND s.organization_id=p.organization_id
		WHERE p.organization_id=$1 ORDER BY s.id LIMIT $2`, org, maxDirectorySchedules+1)
	if err != nil {
		return nil, directoryUnavailable
	}
	schedules, err := directoryScheduleIDs(rows)
	if err != nil || len(schedules) > maxDirectorySchedules {
		return nil, directoryUnavailable
	}
	current, err := schedulemanager.ResolveRosters(ctx, tx, schedules)
	if err != nil {
		return nil, directoryUnavailable
	}
	observedStarts, err := directoryOpenStarts(ctx, tx, schedules, dayStart, asOf)
	if err != nil {
		return nil, err
	}
	result := make(map[string][]directoryInterval)
	intervalCount := 0
	for _, id := range schedules {
		if ctx.Err() != nil {
			return nil, directoryUnavailable
		}
		confirmed := make(map[string]bool)
		for _, userID := range current[id] {
			confirmed[userID] = true
		}
		shifts, err := q.OnCallStore.DirectoryForecast(ctx, tx, id.String(), dayStart, until)
		if err != nil {
			return nil, directoryUnavailable
		}
		for _, shift := range shifts {
			if !shift.End.After(asOf) || !shift.Start.Before(until) {
				continue
			}
			start, end := shift.Start, shift.End
			onNow := !start.After(asOf)
			knownStart := !onNow
			if onNow {
				if !confirmed[shift.UserID] {
					continue // The authoritative current roster did not confirm this source.
				}
				delete(confirmed, shift.UserID)
				observed := observedStarts[id][shift.UserID]
				// The roster establishes the current person. The materialized
				// open interval supplies a timestamp only when the live
				// range source corroborates its start at the current point.
				if !observed.IsZero() && !observed.Before(start) {
					start, knownStart = observed, true
				} else {
					start = asOf
				}
			}
			result[shift.UserID] = append(result[shift.UserID], directoryInterval{
				start: start, end: end, now: onNow, confirmed: knownStart,
			})
			intervalCount++
		}
		for userID := range confirmed {
			result[userID] = append(result[userID], directoryInterval{start: asOf, now: true})
			intervalCount++
		}
		if len(result) > 1024 || intervalCount > 8192 {
			return nil, directoryUnavailable
		}
	}
	return result, nil
}

func directoryOpenStarts(ctx context.Context, tx *sql.Tx, schedules []uuid.UUID, dayStart, asOf time.Time) (map[uuid.UUID]map[string]time.Time, error) {
	starts := make(map[uuid.UUID]map[string]time.Time)
	if len(schedules) == 0 {
		return starts, nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT schedule_id,user_id,greatest(max(start_time),$2)
		FROM schedule_on_call_users
		WHERE schedule_id=ANY($1::uuid[]) AND end_time IS NULL AND start_time<=$3
		GROUP BY schedule_id,user_id LIMIT 8193`, pq.Array(schedules), dayStart, asOf)
	if err != nil {
		return nil, directoryUnavailable
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var sched uuid.UUID
		var user string
		var start time.Time
		if err := rows.Scan(&sched, &user, &start); err != nil {
			return nil, directoryUnavailable
		}
		count++
		if count > 8192 {
			return nil, directoryUnavailable
		}
		if starts[sched] == nil {
			starts[sched] = make(map[string]time.Time)
		}
		starts[sched][user] = start
	}
	if rows.Err() != nil {
		return nil, directoryUnavailable
	}
	return starts, nil
}

func (q *Query) OnCallDirectory(ctx context.Context, locator string, first *int, after *string) (*graphql2.OnCallDirectory, error) {
	if _, err := validateLocator(locator); err != nil {
		return nil, err
	}
	limit, err := directoryPageSize(first)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := directoryReadTx(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "directory detail", tx)
	settings, err := allowDirectoryProjection(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := &graphql2.OnCallDirectory{
		Organization: &graphql2.OnCallDirectoryOrganization{Locator: locator},
		People:       []graphql2.OnCallDirectoryPerson{},
	}
	var org uuid.UUID
	var asOf time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT o.id,o.display_name,n.iana_time_zone,now()
		FROM on_call_directory_organizations d
		JOIN normal_organizations n ON n.organization_id=d.organization_id
		JOIN organizations o ON o.id=n.organization_id AND o.classification=n.organization_classification
		WHERE d.enabled AND d.locator=$1`, locator).Scan(&org, &out.Organization.DisplayName, &out.TimeZone, &asOf)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errDirectoryOrganizationUnavailable
	}
	if err != nil {
		return nil, directoryUnavailable
	}
	loc, err := util.LoadLocation(out.TimeZone)
	if err != nil {
		return nil, directoryUnavailable
	}
	start, end, err := oncalldirectory.CivilDay(asOf, loc)
	if err != nil {
		return nil, directoryUnavailable
	}
	out.LocalDate = start.In(loc).Format(time.DateOnly)
	out.AsOf, out.NextDay = asOf.In(loc).Format(time.RFC3339Nano), end.In(loc).Format(time.RFC3339Nano)
	cursor, err := loadDirectoryCursor(q.PreviewSigner, after, "detail:"+locator+":"+out.LocalDate, asOf)
	if err != nil {
		return nil, err
	}
	spans, err := q.directoryShifts(ctx, tx, org, start, asOf, end)
	if err != nil {
		return nil, err
	}
	policy, err := expiryrecipient.NewPolicy(settings.AllowedWorkDomains)
	if err != nil {
		return nil, directoryUnavailable
	}
	people, err := loadDirectoryPeople(ctx, tx, org, locator+":"+out.LocalDate, spans, loc)
	if err != nil {
		return nil, err
	}
	if cursor.Key != "" {
		i := slices.IndexFunc(people, func(person directoryPerson) bool { return person.value.DisplayKey == cursor.Key })
		if i < 0 {
			return nil, validation.NewFieldError("after", "directory page has expired or changed")
		}
		people = people[i+1:]
	}
	if len(people) > limit {
		people = people[:limit]
		cursor.Key = people[limit-1].value.DisplayKey
		out.NextCursor, err = encodeDirectoryCursor(q.PreviewSigner, cursor)
		if err != nil {
			return nil, err
		}
	}
	if err := loadDirectoryContacts(ctx, tx, org, people, policy); err != nil {
		return nil, err
	}
	for _, person := range people {
		out.People = append(out.People, person.value)
	}
	if err := tx.Commit(); err != nil {
		return nil, directoryUnavailable
	}
	return out, nil
}

func validateLocator(locator string) (uuid.UUID, error) {
	id, err := uuid.Parse(locator)
	if err != nil || id == uuid.Nil || locator != id.String() {
		return uuid.Nil, directoryUnavailable
	}
	return id, nil
}

type directoryPerson struct {
	id    uuid.UUID
	first time.Time
	value graphql2.OnCallDirectoryPerson
}

func loadDirectoryPeople(ctx context.Context, tx *sql.Tx, org uuid.UUID, scope string, spans map[string][]directoryInterval, loc *time.Location) ([]directoryPerson, error) {
	if len(spans) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(spans))
	for id := range spans {
		ids = append(ids, id)
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT u.id,u.name FROM users u
		JOIN (`+organization.CurrentUserOrganizationsQuery+`) a ON a.id=u.id
		WHERE a.effective_organization_id=$1 AND u.id=ANY($2::uuid[])`, org, pq.Array(ids))
	if err != nil {
		return nil, directoryUnavailable
	}
	defer rows.Close()
	var result []directoryPerson
	for rows.Next() {
		var person directoryPerson
		if err := rows.Scan(&person.id, &person.value.DisplayName); err != nil {
			return nil, directoryUnavailable
		}
		personalSpans := directoryMergeIntervals(spans[person.id.String()])
		sum := sha256.Sum256([]byte(scope + ":" + person.id.String()))
		person.value.DisplayKey = base64.RawURLEncoding.EncodeToString(sum[:18])
		person.value.Contacts = []graphql2.OnCallDirectoryContact{}
		person.first = personalSpans[0].start
		for _, span := range personalSpans {
			entry := graphql2.OnCallDirectoryInterval{Start: span.start.In(loc).Format(time.RFC3339Nano), StartConfirmed: span.confirmed, OnCallNow: span.now}
			if !span.end.IsZero() {
				end := span.end.In(loc).Format(time.RFC3339Nano)
				entry.End = &end
			}
			person.value.OnCallNow = person.value.OnCallNow || span.now
			person.value.Intervals = append(person.value.Intervals, entry)
		}
		result = append(result, person)
	}
	if rows.Err() != nil {
		return nil, directoryUnavailable
	}
	slices.SortFunc(result, func(a, b directoryPerson) int {
		if a.value.OnCallNow != b.value.OnCallNow {
			if a.value.OnCallNow {
				return -1
			}
			return 1
		}
		if order := a.first.Compare(b.first); order != 0 {
			return order
		}
		if order := strings.Compare(strings.ToLower(a.value.DisplayName), strings.ToLower(b.value.DisplayName)); order != 0 {
			return order
		}
		return strings.Compare(a.value.DisplayKey, b.value.DisplayKey)
	})
	return result, nil
}

func loadDirectoryContacts(ctx context.Context, tx *sql.Tx, org uuid.UUID, people []directoryPerson, policy expiryrecipient.Policy) error {
	if len(people) == 0 {
		return nil
	}
	ids := make([]string, 0, len(people))
	index := make(map[uuid.UUID]int, len(people))
	for i, person := range people {
		ids = append(ids, person.id.String())
		index[person.id] = i
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT c.user_id,c.dest,c.type,c.value,c.directory_purpose
		FROM user_contact_methods c JOIN users u ON u.id=c.user_id
		WHERE c.user_id=ANY($1::uuid[]) AND c.directory_grant_home=$2
		 AND c.directory_authority_version=u.personal_key_authority_version
		 AND NOT c.private AND NOT c.pending AND NOT c.disabled AND c.directory_verified_at IS NOT NULL
		 AND c.directory_purpose IS NOT NULL
		ORDER BY c.user_id,c.directory_purpose,c.id LIMIT 2049`, pq.Array(ids), org)
	if err != nil {
		return directoryUnavailable
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var who uuid.UUID
		var c directoryContact
		if err := rows.Scan(&who, &c.dest, &c.legacyType, &c.legacyValue, &c.purpose); err != nil {
			return directoryUnavailable
		}
		count++
		if count > 2048 {
			return directoryUnavailable
		}
		if contact, ok := oncalldirectory.ProjectContact(c.dest, c.legacyType, c.legacyValue, c.purpose.String, policy); ok {
			p := &people[index[who]].value
			p.Contacts = append(p.Contacts, graphql2.OnCallDirectoryContact{
				Purpose: graphql2.ContactDirectoryPurpose(contact.Purpose), Label: contact.Label, Address: contact.Address,
			})
		}
	}
	if rows.Err() != nil {
		return directoryUnavailable
	}
	return nil
}
