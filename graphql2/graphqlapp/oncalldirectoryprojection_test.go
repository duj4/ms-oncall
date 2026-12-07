package graphqlapp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDirectoryMergeIntervalsWithUnknownEnd(t *testing.T) {
	at := func(hour int) time.Time {
		return time.Date(2026, time.December, 7, hour, 0, 0, 0, time.UTC)
	}
	intervals := []directoryInterval{
		{start: at(15), end: at(16), confirmed: true},
		{start: at(10), now: true},
		{start: at(12), end: at(14), confirmed: true},
		{start: at(11), end: at(12), confirmed: true},
		{start: at(9), end: at(12), confirmed: true},
	}
	require.Equal(t, []directoryInterval{
		{start: at(9), end: at(14), confirmed: true},
		{start: at(10), now: true},
		{start: at(15), end: at(16), confirmed: true},
	}, directoryMergeIntervals(intervals))
}
