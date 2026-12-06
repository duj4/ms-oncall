package integrationkeyexpiry

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEffectiveStage(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		remaining time.Duration
		stage     int
		next      time.Duration
	}{
		{336*time.Hour + time.Microsecond, 0, 0},
		{336 * time.Hour, 14, 168 * time.Hour},
		{168*time.Hour + time.Microsecond, 14, time.Microsecond},
		{168 * time.Hour, 7, 144 * time.Hour},
		{24*time.Hour + time.Microsecond, 7, time.Microsecond},
		{24 * time.Hour, 1, 24 * time.Hour},
		{time.Microsecond, 1, time.Microsecond},
		{0, 0, 0},
		{-time.Microsecond, 0, 0},
	} {
		t.Run(test.remaining.String(), func(t *testing.T) {
			stage, end := effectiveStage(now.Add(test.remaining), now)
			require.Equal(t, test.stage, stage)
			if stage > 0 {
				require.Equal(t, test.next, end.Sub(now))
			} else {
				require.True(t, end.IsZero())
			}
		})
	}
}
