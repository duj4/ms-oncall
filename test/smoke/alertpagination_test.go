package smoke

import (
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const alertPaginationQuery = `query($opts:AlertSearchOptions) {
	alerts(input:$opts) {
		nodes { alertID serviceID service { id organization { id } } }
		pageInfo { hasNextPage endCursor }
	}
}`

type alertPaginationFixture struct {
	*signedReadFixture
	services map[int]string
	at       time.Time
}

func newAlertPaginationFixture(t *testing.T) *alertPaginationFixture {
	t.Helper()
	f := &alertPaginationFixture{
		signedReadFixture: newSignedReadFixture(t),
		services:          make(map[int]string),
		at:                time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC),
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := f.h.App().DB().ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
	}
	for _, side := range []string{"a", "b"} {
		firstID := f.alerts[side+"1"]
		for i, row := range []struct {
			hour, service int
			status        string
			needle        bool
		}{
			{3, 1, "closed", true},
			{1, 2, "closed", true},
			{2, 1, "triggered", true},
			{2, 2, "active", false},
			{1, 1, "triggered", true},
			{4, 2, "closed", false},
		} {
			id := firstID + i
			service := f.h.UUID(fmt.Sprintf("signed-service-%s%d", side, row.service))
			f.services[id] = service
			summary := fmt.Sprintf("Pagination alternate %s%d", side, id)
			if row.needle {
				summary = fmt.Sprintf("Pagination needle %s%d", side, id)
			}
			created := f.hour(row.hour)
			if i < 2 {
				exec("UPDATE alerts SET created_at=$2,summary=$3 WHERE id=$1", id, created, summary)
			} else {
				var dedupKey *string
				if row.status != "closed" {
					key := fmt.Sprintf("auto:1:pagination-%d", id)
					dedupKey = &key
				}
				exec("INSERT INTO alerts(id,service_id,status,summary,created_at,dedup_key) VALUES ($1,$2,$3,$4,$5,$6)",
					id, service, row.status, summary, created, dedupKey)
			}
			if row.status == "closed" {
				closedAt := []int{12, 11, 0, 0, 0, 13}[i]
				exec("INSERT INTO alert_metrics(alert_id,service_id,closed_at) VALUES ($1,$2,$3)", id, service, f.hour(closedAt))
			}
		}
	}
	return f
}

func (f *alertPaginationFixture) hour(hour int) time.Time {
	return f.at.Add(time.Duration(hour) * time.Hour)
}

func (f *alertPaginationFixture) page(t *testing.T, label, actor, home string, opts map[string]any, want []int, more bool) ([]int, string) {
	t.Helper()
	response := f.request(t, label, actor, alertPaginationQuery, map[string]any{"opts": opts})
	page := signedReadDecodePage(t, response, "alerts")
	ids := make([]int, 0, len(page.Nodes))
	for _, node := range page.Nodes {
		ids = append(ids, node.AlertID)
		require.Contains(t, f.services, node.AlertID)
		require.Equal(t, f.services[node.AlertID], node.ServiceID)
		require.NotNil(t, node.Service)
		require.Equal(t, node.ServiceID, node.Service.ID)
		require.Equal(t, f.orgs[home], node.Service.Organization.ID)
	}
	t.Logf("pagination %s expected=%v actual=%v hasNextPage=%t endCursorPresent=%t", label, want, ids,
		page.PageInfo.HasNextPage, page.PageInfo.EndCursor != "")
	require.Equal(t, want, ids, label)
	require.Equal(t, more, page.PageInfo.HasNextPage, label)
	require.Equal(t, len(want) > 0, page.PageInfo.EndCursor != "", label)
	return ids, page.PageInfo.EndCursor
}

type alertPaginationCase struct {
	actor, home string
	options     map[string]any
	want        []int
}

func (f *alertPaginationFixture) walk(t *testing.T, tc alertPaginationCase, size int) int {
	t.Helper()
	witness, _ := f.page(t, "unpaged", tc.actor, tc.home, tc.options, tc.want, false)
	current := maps.Clone(tc.options)
	current["first"] = size

	all := make([]int, 0, len(tc.want))
	for offset := 0; ; {
		end := min(offset+size, len(tc.want))
		more := end < len(tc.want)
		part, cursor := f.page(t, fmt.Sprintf("page %d", offset/size+1), tc.actor, tc.home, current, tc.want[offset:end], more)
		all = append(all, part...)
		if !more {
			break
		}
		offset = end
		// The next request uses the unmodified server cursor, including its filters.
		current = map[string]any{"first": size, "after": cursor}
	}
	require.Equal(t, witness, all, "complete cursor sequence matches the unpaged witness")
	t.Logf("pagination complete expected=%v actual=%v", tc.want, all)
	return len(all)
}

func TestSignedAlertPagination(t *testing.T) {
	f := newAlertPaginationFixture(t)
	for _, sort := range []struct {
		name string
		want []int
	}{
		{"dateID", []int{16, 11, 14, 13, 15, 12}},
		{"dateIDReverse", []int{12, 15, 13, 14, 11, 16}},
		{"statusID", []int{15, 13, 14, 16, 12, 11}},
	} {
		t.Run(sort.name, func(t *testing.T) {
			opts := make(map[string]any)
			if sort.name != "statusID" {
				opts["sort"] = sort.name
			}
			for _, size := range []int{1, 2, 4, 6} {
				t.Run(fmt.Sprintf("page-size-%d", size), func(t *testing.T) {
					n := f.walk(t, alertPaginationCase{"member-a", "a", opts, sort.want}, size)
					t.Attr("pgtest.checked", fmt.Sprintf("alerts=%d", n))
				})
			}
			t.Run("after-final", func(t *testing.T) {
				full := maps.Clone(opts)
				full["first"] = len(sort.want)
				ids, last := f.page(t, "exact full final page", "member-a", "a", full, sort.want, false)
				tail, _ := f.page(t, "after final page", "member-a", "a", map[string]any{"after": last}, []int{}, false)
				t.Attr("pgtest.checked", fmt.Sprintf("final=%d tail=%d", len(ids), len(tail)))
			})
			if sort.name == "statusID" {
				t.Run("empty-and-single", func(t *testing.T) {
					empty := f.walk(t, alertPaginationCase{"member-a", "a", map[string]any{"search": "absentpagination"}, []int{}}, 1)
					single := f.walk(t, alertPaginationCase{"member-a", "a", map[string]any{"search": "16"}, []int{16}}, 1)
					t.Attr("pgtest.checked", fmt.Sprintf("empty=%d single=%d", empty, single))
				})
				return
			}
			t.Run("organization", func(t *testing.T) { f.checkAlertPaginationScope(t, sort.name, sort.want) })
			t.Run("filters", func(t *testing.T) { f.checkAlertPaginationFilters(t, sort.name) })
		})
	}
}

func (f *alertPaginationFixture) checkAlertPaginationScope(t *testing.T, sort string, a []int) {
	t.Helper()
	b := make([]int, len(a))
	for i, id := range a {
		b[i] = id + 10
	}
	opts := map[string]any{"sort": sort}
	for _, tc := range []alertPaginationCase{
		{"admin-a", "a", opts, a},
		{"pa-a", "a", opts, a},
		{"member-b", "b", opts, b},
		{"admin-b", "b", opts, b},
	} {
		t.Run(tc.actor, func(t *testing.T) { t.Attr("pgtest.checked", fmt.Sprintf("alerts=%d", f.walk(t, tc, 2))) })
	}
	t.Run("cross-home-cursor", func(t *testing.T) {
		first := map[string]any{"sort": sort, "first": 1}
		_, aCursor := f.page(t, "A PA source cursor", "pa-a", "a", first, a[:1], true)
		_, bCursor := f.page(t, "B admin source cursor", "admin-b", "b", first, b[:1], true)
		rejected := 0
		for _, request := range []struct{ actor, cursor string }{{"pa-a", bCursor}, {"member-b", aCursor}} {
			input := map[string]any{"first": 2, "after": request.cursor}
			response := f.request(t, "cross-home cursor rejected", request.actor, alertPaginationQuery, map[string]any{"opts": input})
			require.Len(t, response.Errors, 1)
			require.Equal(t, "Alert search scope changed", response.Errors[0].Message)
			require.Empty(t, response.Data)
			rejected++
		}
		t.Attr("pgtest.checked", fmt.Sprintf("rejected=%d", rejected))
	})
}

func (f *alertPaginationFixture) checkAlertPaginationFilters(t *testing.T, sort string) {
	t.Helper()
	serviceA1 := f.h.UUID("signed-service-a1")
	serviceB1 := f.h.UUID("signed-service-b1")
	for _, tc := range []struct {
		name string
		opts map[string]any
		desc []int
		asc  []int
	}{
		{"search-summary", map[string]any{"search": "needle"}, []int{11, 13, 15, 12}, []int{12, 15, 13, 11}},
		{"search-service-name", map[string]any{"search": "Signed Service a1"}, []int{11, 13, 15}, []int{15, 13, 11}},
		{"service", map[string]any{"filterByServiceID": []string{serviceA1}}, []int{11, 13, 15}, []int{15, 13, 11}},
		{"foreign-service", map[string]any{"filterByServiceID": []string{serviceB1}}, []int{}, []int{}},
		{"status", map[string]any{"filterByStatus": []string{"StatusUnacknowledged", "StatusAcknowledged"}}, []int{14, 13, 15}, []int{15, 13, 14}},
		{"created-before", map[string]any{"createdBefore": f.hour(2)}, []int{15, 12}, []int{12, 15}},
		{"not-created-before", map[string]any{"notCreatedBefore": f.hour(2)}, []int{16, 11, 14, 13}, []int{13, 14, 11, 16}},
		{"omit", map[string]any{"omit": []int{14, 15}}, []int{16, 11, 13, 12}, []int{12, 13, 11, 16}},
		{"closed-before", map[string]any{"closedBefore": f.hour(13)}, []int{11, 12}, []int{12, 11}},
		{"not-closed-before", map[string]any{"notClosedBefore": f.hour(11)}, []int{16, 11}, []int{11, 16}},
		{"single-by-id", map[string]any{"search": "16"}, []int{16}, []int{16}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts["sort"] = sort
			want := tc.desc
			if sort == "dateIDReverse" {
				want = tc.asc
			}
			n := f.walk(t, alertPaginationCase{"pa-a", "a", tc.opts, want}, 1)
			t.Attr("pgtest.checked", fmt.Sprintf("alerts=%d", n))
		})
	}
}
