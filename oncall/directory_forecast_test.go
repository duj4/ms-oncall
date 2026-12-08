package oncall

import (
	"testing"
	"time"

	"github.com/target/goalert/assignment"
	"github.com/target/goalert/override"
	"github.com/target/goalert/schedule/rule"
)

func TestDirectoryForecastUsesExactOverrideBoundary(t *testing.T) {
	start := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)
	handoff := start.Add(15*time.Second + 750*time.Microsecond)
	end := start.Add(5 * time.Minute)
	shared := state{
		loc:       time.UTC,
		rules:     []ResolvedRule{{Rule: *rule.NewAlwaysActive("schedule", assignment.UserTarget("first"))}},
		overrides: []override.UserOverride{{Start: handoff, End: end, AddUserID: "second", RemoveUserID: "first"}},
	}
	shifts := shared.forecast(start, end)
	if len(shifts) != 2 || shifts[0].UserID != "first" || shifts[1].UserID != "second" ||
		!shifts[0].End.Equal(handoff) || !shifts[1].Start.Equal(handoff) {
		t.Fatalf("unexpected precise shared forecast: %+v", shifts)
	}
}
