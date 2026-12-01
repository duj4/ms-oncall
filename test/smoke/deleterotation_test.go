package smoke

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestDeleteRotation tests that it is possible to delete a rotation with participants
func TestDeleteRotation(t *testing.T) {
	t.Parallel()

	const sql = `
	insert into users (id, name, email, role)
	values
		({{uuid "u1"}}, 'bob', 'joe', 'user'),
		({{uuid "u2"}}, 'ben', 'josh', 'user');
	
	insert into rotations (id, name, description, type, start_time, time_zone, organization_id)
	values
		({{uuid "r1"}}, 'test', 'test', 'daily', now(), 'UTC', {{smokeOrganizationID}});
	
	insert into rotation_participants (id, rotation_id, user_id, position)
	values
		({{uuid ""}}, {{uuid "r1"}}, {{uuid "u1"}},0),
		({{uuid ""}}, {{uuid "r1"}}, {{uuid "u2"}},1);
`

	h := harness.NewHarness(t, sql, "ms-oncall-resource-root-organization-ownership-persistence-v1")
	defer h.Close()

	id := h.UUID("r1")
	query := nativeDelete("rotation", id)
	unconfirmed := h.GraphQLQuery2(query)
	require.Len(t, unconfirmed.Errors, 1)
	require.Equal(t, "DELETION_CONFIRMATION_REQUIRED", unconfirmed.Errors[0].Extensions.Code)
	require.Equal(t, 1, serviceManagementCount(t, h, "rotations", id))
	require.EqualValues(t, 2, sd8Scalar(t, h, `SELECT count(*) FROM rotation_participants WHERE rotation_id=$1`, id))

	confirmed := nativeConfirmedQuery(t, h, harness.DefaultGraphQLAdminUserID, "ROTATION", []string{id}, query)
	result := h.GraphQLQuery2(confirmed)
	require.Empty(t, result.Errors)
	require.JSONEq(t, `{"deleteAll":true}`, string(result.Data))
	require.Zero(t, serviceManagementCount(t, h, "rotations", id))
	require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM rotation_participants WHERE rotation_id=$1`, id))
}
