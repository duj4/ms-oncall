package smoke

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

const staffingPreviewFields = `{impactVersion complete canProceed requiresConfirmation}`

func staffingPreviewQuery(operation, fields string) string {
	return fmt.Sprintf(`query{preview:%s(input:{%s})%s}`, operation, fields, staffingPreviewFields)
}

func requireStaffingPreviewVersion(t *testing.T, data json.RawMessage, destructive bool) string {
	t.Helper()
	var result struct {
		Preview struct {
			ImpactVersion                              string
			Complete, CanProceed, RequiresConfirmation bool
		}
	}
	require.NoError(t, json.Unmarshal(data, &result))
	require.True(t, result.Preview.Complete)
	require.True(t, result.Preview.CanProceed)
	require.Equal(t, destructive, result.Preview.RequiresConfirmation)
	require.NotEmpty(t, result.Preview.ImpactVersion)
	return result.Preview.ImpactVersion
}

func staffingConfirmationFields(version string) string {
	return fmt.Sprintf(`,confirmation:{expectedImpactVersion:%q,acknowledgeImpacts:true}`, version)
}

func TestSignedRotationPreviewHistoricalRosterValidation(t *testing.T) {
	h := rotationAuditHarness(t)
	ikSetAuthority(t, h, "ORG_ADMIN", false)
	actor, b, c := h.UUID("user-a"), h.UUID("user-b"), h.UUID("user-c")
	id := h.UUID("rotation-a")

	const preview = `query($input:UpdateRotationInput!){preview:previewUpdateRotation(input:$input)` + staffingPreviewFields + `}`
	const update = `mutation($input:UpdateRotationInput!){updateRotation(input:$input)}`
	call := func(query string, input map[string]any) *harness.QLResponse {
		t.Helper()
		return h.GraphQLQueryUserVarsT(t, actor, query, "", map[string]any{"input": input})
	}
	version := func(input map[string]any, destructive bool) string {
		t.Helper()
		r := call(preview, input)
		require.Empty(t, r.Errors)
		return requireStaffingPreviewVersion(t, r.Data, destructive)
	}
	confirm := func(input map[string]any, v string) map[string]any {
		confirmed := maps.Clone(input)
		confirmed["confirmation"] = map[string]any{"expectedImpactVersion": v, "acknowledgeImpacts": true}
		return confirmed
	}
	snapshot := func() string { return rotationActualProjection(t, h, id) }
	committed := func() int {
		t.Helper()
		var n int
		require.NoError(t, h.App().DB().QueryRowContext(t.Context(), `SELECT count(*) FROM schedule_rotation_update_audit_events WHERE target_id=$1 AND outcome='committed'`, id).Scan(&n))
		return n
	}
	assertUnchanged := func(before string, count int) {
		t.Helper()
		require.JSONEq(t, before, snapshot())
		require.Equal(t, count, committed())
	}
	apply := func(label string, input map[string]any) (string, string) {
		t.Helper()
		before, count := snapshot(), committed()
		result := call(update, input)
		require.Empty(t, result.Errors)
		require.JSONEq(t, `{"updateRotation":true}`, string(result.Data))
		after := snapshot()
		require.Equal(t, count+1, committed())
		require.JSONEq(t, before, rotationSavedProjection(t, h, id, "before"))
		require.JSONEq(t, after, rotationSavedProjection(t, h, id, "after"))
		rotationEffectEvidence(t, label, map[string]json.RawMessage{"before": json.RawMessage(before), "after": json.RawMessage(after)})
		return before, after
	}
	type roster struct {
		Participants []struct {
			ID, User string
			Position int
		}
		Count int
		State *struct {
			ID, Version int64
			Position    int
			Participant string
			Start       time.Time
		}
	}
	parse := func(value string) roster {
		t.Helper()
		var r roster
		require.NoError(t, json.Unmarshal([]byte(value), &r))
		return r
	}
	invalidate := func(user string) {
		t.Helper()
		result, err := h.App().DB().ExecContext(t.Context(), `DELETE FROM user_organization_assignments WHERE user_id=$1`, user)
		require.NoError(t, err)
		rows, err := result.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, rows)
	}
	deny := func(query string, input map[string]any, code string) {
		t.Helper()
		before, count := snapshot(), committed()
		r := call(query, input)
		require.Len(t, r.Errors, 1)
		require.Equal(t, code, r.Errors[0].Extensions.Code)
		assertUnchanged(before, count)
	}

	_, initial := apply("eligible-roster", map[string]any{"id": id, "userIDs": []string{actor, b, c}, "activeUserIndex": 2})
	require.Equal(t, 3, parse(initial).Count)
	require.Equal(t, 2, parse(initial).State.Position)

	shrink := map[string]any{"id": id, "userIDs": []string{actor, b}}
	stale := version(shrink, true)
	invalidate(c)
	// Only the removed user's eligibility changed. Its position and row still bind the version.
	deny(update, confirm(shrink, stale), "DELETION_DEPENDENCY_CHANGED")
	retained := map[string]any{"id": id, "userIDs": []string{actor, b, c}}
	deny(preview, retained, "DELETION_UNAVAILABLE")
	before, count := snapshot(), committed()
	r := call(update, retained)
	require.Len(t, r.Errors, 1)
	require.Equal(t, "user does not exist", r.Errors[0].Message)
	assertUnchanged(before, count)
	deny(update, shrink, "DELETION_CONFIRMATION_REQUIRED")

	for _, tc := range []struct {
		label, description string
		input              map[string]any
	}{
		{"omitted-roster", "Keep roster with omitted list", map[string]any{"id": id}},
		{"null-roster", "Keep roster with null list", map[string]any{"id": id, "userIDs": nil}},
	} {
		tc.input["description"] = tc.description
		before, count := snapshot(), committed()
		version(tc.input, false)
		assertUnchanged(before, count)
		oldRaw, newRaw := apply(tc.label, tc.input)
		old, next := parse(oldRaw), parse(newRaw)
		require.Equal(t, old.Participants, next.Participants)
		require.Equal(t, old.Count, next.Count)
		require.NotNil(t, old.State)
		require.NotNil(t, next.State)
		require.True(t, next.State.Start.After(old.State.Start))
		old.State.Start = next.State.Start // Scalar writes refresh shift_start.
		require.Equal(t, old.State, next.State)
		require.Equal(t, tc.description, epB1Scalar(t, h, `SELECT description FROM rotations WHERE id=$1`, id))
	}

	before, count = snapshot(), committed()
	current := version(shrink, true)
	assertUnchanged(before, count)
	require.NotEqual(t, stale, current)
	oldRaw, newRaw := apply("confirmed-historical-shrink", confirm(shrink, current))
	old, next := parse(oldRaw), parse(newRaw)
	require.Equal(t, old.Participants[:2], next.Participants)
	require.Equal(t, actor, next.Participants[0].User)
	require.Equal(t, b, next.Participants[1].User)
	require.Equal(t, 0, next.Participants[0].Position)
	require.Equal(t, 1, next.Participants[1].Position)
	require.Equal(t, 2, next.Count)
	require.NotNil(t, old.State)
	require.NotNil(t, next.State)
	old.State.Position = 0
	old.State.Participant = next.Participants[0].ID
	require.Equal(t, old.State, next.State)

	invalidate(b)
	empty := map[string]any{"id": id, "userIDs": []string{}}
	deny(update, empty, "DELETION_CONFIRMATION_REQUIRED")
	before, count = snapshot(), committed()
	clearVersion := version(empty, true)
	assertUnchanged(before, count)
	_, cleared := apply("confirmed-historical-clear", confirm(empty, clearVersion))
	require.JSONEq(t, `{"participants":[],"count":0,"state":null}`, cleared)
}
