package oncalldirectory

import (
	"errors"
	"time"
)

var ErrDayUnavailable = errors.New("organization day is unavailable")

// CivilDay uses the earliest real instant for each date boundary. A forward
// offset transition can skip midnight or the entire following date. A backward
// transition can repeat midnight. ZoneBounds avoids guessing which side of the
// change time.Date will choose.
func CivilDay(asOf time.Time, loc *time.Location) (start, end time.Time, err error) {
	year, month, day := asOf.In(loc).Date()
	localStart := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	start = firstCivilInstant(localStart, loc)
	end = firstCivilInstant(localStart.AddDate(0, 0, 1), loc)
	if start.IsZero() || end.IsZero() || asOf.Before(start) || !asOf.Before(end) {
		return time.Time{}, time.Time{}, ErrDayUnavailable
	}
	return start, end, nil
}

func firstCivilInstant(wall time.Time, loc *time.Location) time.Time {
	const margin = 48 * time.Hour
	limit := wall.Add(margin)
	for lower := wall.Add(-margin); lower.Before(limit); {
		local := lower.In(loc)
		_, offset := local.Zone()
		_, upper := local.ZoneBounds()
		instant := wall.Add(-time.Duration(offset) * time.Second)
		if instant.Before(lower) {
			instant = lower
		}
		if upper.IsZero() || instant.Before(upper) {
			return instant
		}
		if !upper.After(lower) {
			break
		}
		lower = upper
	}
	return time.Time{}
}
