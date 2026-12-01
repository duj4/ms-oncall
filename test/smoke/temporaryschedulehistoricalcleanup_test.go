package smoke

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/schedule"
	audit "github.com/target/goalert/schedule/jsonupdateaudit"
	"github.com/target/goalert/test/smoke/harness"
)

func TestSignedTemporaryScheduleHistoricalCleanup(t *testing.T) {
	h := harness.NewHarness(t, `
INSERT INTO users (id, name, email, role) VALUES
	({{uuid "user-a"}}, 'Synthetic schedule administrator', '', 'user'),
	({{uuid "cleanup-first"}}, 'Synthetic first participant', '', 'user'),
	({{uuid "cleanup-middle"}}, 'Synthetic middle participant', '', 'user'),
	({{uuid "cleanup-last"}}, 'Synthetic last participant', '', 'user');
INSERT INTO schedules (id, name, time_zone, organization_id)
VALUES ({{uuid "cleanup-schedule"}}, 'Synthetic historical cleanup', 'UTC', {{smokeOrganizationID}});
`, "")
	ikSetAuthority(t, h, "ORG_ADMIN", false)
	pauseStepOrganizationEngine(t, h)

	db := h.App().DB()
	org := uuid.MustParse(harness.SmokeOrganizationID)
	id, actor := h.UUID("cleanup-schedule"), h.UUID("user-a")
	users := []string{h.UUID("cleanup-first"), h.UUID("cleanup-middle"), h.UUID("cleanup-last")}
	organizationStore := organization.NewStore(db)
	for _, userID := range users {
		require.NoError(t, organizationStore.ValidateUserOrganizationTx(t.Context(), nil, uuid.MustParse(userID), org))
	}

	start := time.Now().UTC().Truncate(time.Hour).Add(48 * time.Hour)
	hour := func(n int) time.Time { return start.Add(time.Duration(n) * time.Hour) }
	shifts := make([]schedule.FixedShift, 0, len(users))
	wire := make([]map[string]any, 0, len(users))
	for index, userID := range users {
		shift := schedule.FixedShift{UserID: userID, Start: hour(index), End: hour(index + 1)}
		shifts = append(shifts, shift)
		wire = append(wire, map[string]any{"userID": userID, "start": shift.Start, "end": shift.End})
	}

	const set = `mutation($input:SetTemporaryScheduleInput!){setTemporarySchedule(input:$input)}`
	const preview = `query($input:ClearTemporarySchedulesInput!){
		preview:previewClearTemporarySchedules(input:$input){impactVersion complete canProceed requiresConfirmation}
	}`
	const clear = `mutation($input:ClearTemporarySchedulesInput!){clearTemporarySchedules(input:$input)}`
	call := func(document string, input map[string]any) *harness.QLResponse {
		t.Helper()
		return h.GraphQLQueryUserVarsT(t, actor, document, "", map[string]any{"input": input})
	}
	readPreview := func(response *harness.QLResponse) string {
		t.Helper()
		require.Empty(t, response.Errors)
		var result struct {
			Preview struct {
				ImpactVersion                              string
				Complete, CanProceed, RequiresConfirmation bool
			}
		}
		require.NoError(t, json.Unmarshal(response.Data, &result))
		require.True(t, result.Preview.Complete && result.Preview.CanProceed && result.Preview.RequiresConfirmation)
		require.NotEmpty(t, result.Preview.ImpactVersion)
		return result.Preview.ImpactVersion
	}
	confirmed := func(input map[string]any, version string, acknowledge bool) map[string]any {
		out := maps.Clone(input)
		out["confirmation"] = map[string]any{"expectedImpactVersion": version, "acknowledgeImpacts": acknowledge}
		return out
	}
	reject := func(response *harness.QLResponse, code string) {
		t.Helper()
		require.Len(t, response.Errors, 1)
		require.Equal(t, code, response.Errors[0].Extensions.Code)
		t.Logf("rejected with %s", code)
	}

	snapshot := func(label string) string {
		t.Helper()
		var state string
		require.NoError(t, db.QueryRowContext(t.Context(), `
			SELECT jsonb_build_object(
			    'schedule', to_jsonb(s),
			    'envelope', to_jsonb(d),
			    'audit', COALESCE((SELECT jsonb_agg(to_jsonb(e) ORDER BY e.occurred_at, e.event_id)
			                      FROM schedule_json_update_audit_events e WHERE e.schedule_id=s.id), '[]'::jsonb)
			)::text
			FROM schedules s JOIN schedule_data d ON d.schedule_id=s.id WHERE s.id=$1
		`, id).Scan(&state))
		t.Logf("cleanup-snapshot %s %s", label, state)
		return state
	}
	assertSchedule := func(state string, expected []schedule.TemporarySchedule, modes ...string) {
		t.Helper()
		var parsed struct {
			Envelope struct{ Data schedule.Data }
			Audit    []json.RawMessage
		}
		require.NoError(t, json.Unmarshal([]byte(state), &parsed))
		require.Equal(t, expected, parsed.Envelope.Data.V1.TemporarySchedules)
		require.Len(t, parsed.Audit, len(modes))
		for _, mode := range modes {
			var count int
			require.NoError(t, db.QueryRowContext(t.Context(), `
				SELECT count(*) FROM schedule_json_update_audit_events e
				JOIN schedule_data d ON d.schedule_id=e.schedule_id AND d.id=e.envelope_id
				WHERE e.schedule_id=$1 AND e.actor_kind='human' AND e.actor_id=$2
				  AND e.home_organization_id=$3 AND e.organization_id=$3 AND e.update_mode=$4
			`, id, actor, org, mode).Scan(&count))
			require.Equal(t, 1, count, "audit for %s", mode)
		}
	}

	setResult := call(set, map[string]any{"scheduleID": id, "start": hour(0), "end": hour(3), "shifts": wire})
	require.Empty(t, setResult.Errors)
	require.JSONEq(t, `{"setTemporarySchedule":true}`, string(setResult.Data))
	setState := snapshot("initial-set")
	initial := []schedule.TemporarySchedule{{Start: hour(0), End: hour(3), Shifts: shifts}}
	assertSchedule(setState, initial, "set")

	input := map[string]any{"scheduleID": id, "start": hour(1), "end": hour(2)}
	eligibleVersion := readPreview(call(preview, input))
	require.Equal(t, setState, snapshot("eligible-preview"))
	t.Log("eligible control preview returned a confirmation version")

	removed, err := db.ExecContext(t.Context(), `DELETE FROM user_organization_assignments WHERE user_id=$1`, users[1])
	require.NoError(t, err)
	rows, err := removed.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, rows)
	require.ErrorIs(t, organizationStore.ValidateUserOrganizationTx(t.Context(), nil, uuid.MustParse(users[1]), org), organization.ErrNotFound)
	for _, userID := range []string{users[0], users[2]} {
		require.NoError(t, organizationStore.ValidateUserOrganizationTx(t.Context(), nil, uuid.MustParse(userID), org))
	}
	t.Logf("middle user %s lost current staffing eligibility; both adjacent users remain eligible", users[1])
	before := snapshot("before-historical-preview")
	require.Equal(t, setState, before)

	reject(call(clear, confirmed(input, eligibleVersion, true)), "DELETION_DEPENDENCY_CHANGED")
	require.Equal(t, before, snapshot("after-stale-participant-state"))

	partial := maps.Clone(input)
	partial["end"] = hour(1).Add(30 * time.Minute)
	reject(call(preview, partial), "DELETION_UNAVAILABLE")
	require.Equal(t, before, snapshot("after-ineligible-survivor-preview"))

	result := call(preview, input)
	require.Equal(t, before, snapshot("after-historical-preview"))
	version := readPreview(result)
	t.Log("historical cleanup preview returned a confirmation version")

	reject(call(clear, input), "DELETION_CONFIRMATION_REQUIRED")
	require.Equal(t, before, snapshot("after-missing-confirmation"))
	reject(call(clear, confirmed(input, version, false)), "DELETION_CONFIRMATION_REQUIRED")
	require.Equal(t, before, snapshot("after-unacknowledged-confirmation"))

	confirmation := confirmed(input, version, true)
	cleared := call(clear, confirmation)
	after := snapshot("after-confirmed-clear")
	require.Empty(t, cleared.Errors)
	require.JSONEq(t, `{"clearTemporarySchedules":true}`, string(cleared.Data))
	expected := []schedule.TemporarySchedule{
		{Start: hour(0), End: hour(1), Shifts: shifts[:1]},
		{Start: hour(2), End: hour(3), Shifts: shifts[2:]},
	}
	assertSchedule(after, expected, "set", "clear")
	var operation string
	var beforeCoverage, afterCoverage, effects []byte
	var effectCount int
	require.NoError(t, db.QueryRowContext(t.Context(), `
		SELECT operation, before_coverage, after_coverage, effects, effect_count
		FROM schedule_json_update_audit_events
		WHERE schedule_id=$1 AND update_mode='clear'
	`, id).Scan(&operation, &beforeCoverage, &afterCoverage, &effects, &effectCount))
	require.Equal(t, audit.Clear, operation)
	for _, item := range []struct {
		raw     []byte
		windows []schedule.TemporarySchedule
	}{{beforeCoverage, initial}, {afterCoverage, expected}} {
		var actual []audit.Coverage
		require.NoError(t, json.Unmarshal(item.raw, &actual))
		want, err := schedule.TemporaryCoverage(item.windows)
		require.NoError(t, err)
		require.Equal(t, want, actual)
	}
	var clearEffects []audit.Effect
	require.NoError(t, json.Unmarshal(effects, &clearEffects))
	require.Equal(t, 2, effectCount)
	require.ElementsMatch(t, []audit.Effect{
		{Coverage: audit.Coverage{Kind: "temporary", Start: audit.Instant(hour(1)), End: audit.Instant(hour(2))}, Change: "coverage_removed", Source: "EXPLICIT"},
		{Coverage: audit.Coverage{Kind: "fixed_shift", UserID: users[1], Start: audit.Instant(hour(1)), End: audit.Instant(hour(2))}, Change: "coverage_removed", Source: "EXPLICIT"},
	}, clearEffects)

	reject(call(clear, confirmation), "DELETION_DEPENDENCY_CHANGED")
	require.Equal(t, after, snapshot("after-stale-configuration"))
}
