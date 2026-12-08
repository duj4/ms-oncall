package oncalldirectory

import (
	"testing"
	"time"
)

func TestCivilDayAtTimeZoneChanges(t *testing.T) {
	for _, test := range []struct {
		zone  string
		asOf  string
		start string
		end   string
	}{
		{"America/New_York", "2026-03-08T15:00:00Z", "2026-03-08T05:00:00Z", "2026-03-09T04:00:00Z"},
		{"America/New_York", "2026-11-01T16:00:00Z", "2026-11-01T04:00:00Z", "2026-11-02T05:00:00Z"},
		{"America/Havana", "2026-03-08T15:00:00Z", "2026-03-08T05:00:00Z", "2026-03-09T04:00:00Z"},
		{"America/Havana", "2024-11-03T16:00:00Z", "2024-11-03T04:00:00Z", "2024-11-04T05:00:00Z"},
		{"Pacific/Apia", "2011-12-29T23:00:00Z", "2011-12-29T10:00:00Z", "2011-12-30T10:00:00Z"},
	} {
		t.Run(test.zone+"/"+test.asOf, func(t *testing.T) {
			loc, err := time.LoadLocation(test.zone)
			if err != nil {
				t.Fatal(err)
			}
			asOf, err := time.Parse(time.RFC3339, test.asOf)
			if err != nil {
				t.Fatal(err)
			}
			start, end, err := CivilDay(asOf.In(time.FixedZone("session", 3*3600)), loc)
			if err != nil {
				t.Fatal(err)
			}
			if start.UTC().Format(time.RFC3339) != test.start || end.UTC().Format(time.RFC3339) != test.end {
				t.Fatalf("unexpected local-day bounds: %s to %s", start, end)
			}
		})
	}
}
