package smoke

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/test/smoke/harness"
)

func TestSignedTemporaryScheduleConfiguration(t *testing.T) {
	h := harness.NewHarness(t, `
INSERT INTO users (id, name, email, role) VALUES
	({{uuid "user-a"}}, 'Synthetic schedule administrator', '', 'user'),
	({{uuid "shift-first"}}, 'Synthetic first participant', '', 'user'),
	({{uuid "shift-second"}}, 'Synthetic second participant', '', 'user');
INSERT INTO schedules (id, name, time_zone, organization_id)
VALUES ({{uuid "temporary-config"}}, 'Synthetic temporary configuration', 'UTC', {{smokeOrganizationID}});
`, "")
	ikSetAuthority(t, h, "ORG_ADMIN", false)
	pauseStepOrganizationEngine(t, h)

	db := h.App().DB()
	scheduleID, actor := h.UUID("temporary-config"), h.UUID("user-a")
	first, second := h.UUID("shift-first"), h.UUID("shift-second")
	var participants int
	require.NoError(t, db.QueryRowContext(t.Context(), `
		SELECT count(*) FROM user_organization_assignments a
		JOIN schedules s ON s.organization_id = a.effective_organization_id
		WHERE s.id = $1 AND a.user_id IN ($2, $3)
	`, scheduleID, first, second).Scan(&participants))
	require.Equal(t, 2, participants)

	const set = `mutation($input:SetTemporaryScheduleInput!){setTemporarySchedule(input:$input)}`
	const clear = `mutation($input:ClearTemporarySchedulesInput!){clearTemporarySchedules(input:$input)}`
	const previewSet = `query($input:SetTemporaryScheduleInput!){
		preview:previewSetTemporarySchedule(input:$input){impactVersion complete canProceed requiresConfirmation}
	}`
	const previewClear = `query($input:ClearTemporarySchedulesInput!){
		preview:previewClearTemporarySchedules(input:$input){impactVersion complete canProceed requiresConfirmation}
	}`
	call := func(document string, input map[string]any) *harness.QLResponse {
		t.Helper()
		return h.GraphQLQueryUserVarsT(t, actor, document, "", map[string]any{"input": input})
	}
	confirm := func(document string, input map[string]any) map[string]any {
		t.Helper()
		response := call(document, input)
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
		out := maps.Clone(input)
		out["confirmation"] = map[string]any{"expectedImpactVersion": result.Preview.ImpactVersion, "acknowledgeImpacts": true}
		return out
	}

	start := time.Now().UTC().Truncate(time.Hour).Add(48 * time.Hour)
	hour := func(n int) time.Time { return start.Add(time.Duration(n) * time.Hour) }
	shift := func(user string, from, to int) schedule.FixedShift {
		return schedule.FixedShift{UserID: user, Start: hour(from), End: hour(to)}
	}
	wireShifts := func(shifts ...schedule.FixedShift) []map[string]any {
		out := make([]map[string]any, 0, len(shifts))
		for _, s := range shifts {
			out = append(out, map[string]any{"userID": s.UserID, "start": s.Start, "end": s.End})
		}
		return out
	}
	window := func(from, to int, shifts ...schedule.FixedShift) schedule.TemporarySchedule {
		return schedule.TemporarySchedule{Start: hour(from), End: hour(to), Shifts: shifts}
	}
	persisted := func(label string, expected []schedule.TemporarySchedule, expectedModes string) string {
		t.Helper()
		var raw, modes, snapshot string
		var matchingAudit bool
		require.NoError(t, db.QueryRowContext(t.Context(), `
			SELECT d.data::text,
			       (SELECT jsonb_agg(e.update_mode ORDER BY e.occurred_at, e.event_id)::text
			        FROM schedule_json_update_audit_events e WHERE e.schedule_id = d.schedule_id),
			       (SELECT bool_and(e.actor_kind = 'human' AND e.actor_id = $2
			                        AND e.organization_id = s.organization_id
			                        AND e.home_organization_id = s.organization_id AND e.envelope_id = d.id)
			        FROM schedule_json_update_audit_events e WHERE e.schedule_id = d.schedule_id),
			       jsonb_build_array(to_jsonb(s), to_jsonb(d),
			          (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.event_id)
			           FROM schedule_json_update_audit_events e WHERE e.schedule_id = d.schedule_id))::text
			FROM schedule_data d JOIN schedules s ON s.id = d.schedule_id WHERE d.schedule_id = $1
		`, scheduleID, actor).Scan(&raw, &modes, &matchingAudit, &snapshot))
		var actual schedule.Data
		require.NoError(t, json.Unmarshal([]byte(raw), &actual))
		t.Logf("%s persisted intervals=%v audit modes=%s matching attribution=%t", label, actual.V1.TemporarySchedules, modes, matchingAudit)
		require.Equal(t, expected, actual.V1.TemporarySchedules)
		require.JSONEq(t, expectedModes, modes)
		require.True(t, matchingAudit)
		return snapshot
	}

	initial := []schedule.TemporarySchedule{window(0, 4, shift(first, 0, 2), shift(second, 2, 4))}
	initialInput := map[string]any{
		"scheduleID": scheduleID, "start": hour(0), "end": hour(4), "shifts": wireShifts(initial[0].Shifts...),
	}
	created := call(set, initialInput)
	require.Empty(t, created.Errors)
	require.JSONEq(t, `{"setTemporarySchedule":true}`, string(created.Data))
	before := persisted("initial set", initial, `["set"]`)

	replacement := map[string]any{
		"scheduleID": scheduleID, "start": hour(1), "end": hour(3), "clearStart": hour(1), "clearEnd": hour(3),
		"shifts": wireShifts(shift(second, 1, 2), shift(first, 2, 3)),
	}
	invalid := maps.Clone(replacement)
	invalid["shifts"] = wireShifts(shift(second, 1, 2), schedule.FixedShift{
		UserID: first, Start: hour(2).Add(45 * time.Minute), End: hour(2).Add(15 * time.Minute),
	})
	rejected := call(set, invalid)
	require.Len(t, rejected.Errors, 1)
	require.Contains(t, rejected.Errors[0].Message, "must be after")
	require.Equal(t, before, persisted("invalid second interval", initial, `["set"]`))

	confirmed := confirm(previewSet, replacement)
	require.Equal(t, before, persisted("replacement preview", initial, `["set"]`))
	updated := call(set, confirmed)
	require.Empty(t, updated.Errors)
	require.JSONEq(t, `{"setTemporarySchedule":true}`, string(updated.Data))
	replaced := []schedule.TemporarySchedule{
		window(0, 4, shift(first, 0, 1), shift(second, 1, 2), shift(first, 2, 3), shift(second, 3, 4)),
	}
	before = persisted("partial replacement", replaced, `["set","set_clear"]`)

	confirmed = confirm(previewClear, map[string]any{"scheduleID": scheduleID, "start": hour(1), "end": hour(3)})
	require.Equal(t, before, persisted("clear preview", replaced, `["set","set_clear"]`))
	cleared := call(clear, confirmed)
	require.Empty(t, cleared.Errors)
	require.JSONEq(t, `{"clearTemporarySchedules":true}`, string(cleared.Data))
	persisted("partial clear", []schedule.TemporarySchedule{
		window(0, 1, shift(first, 0, 1)), window(3, 4, shift(second, 3, 4)),
	}, `["set","set_clear","clear"]`)
}
