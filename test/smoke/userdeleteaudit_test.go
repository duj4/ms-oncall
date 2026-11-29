package smoke

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

func sd8Scalar(t *testing.T, h *harness.Harness, q string, args ...any) int64 {
	t.Helper()
	var n int64
	require.NoError(t, h.App().DB().QueryRow(q, args...).Scan(&n))
	return n
}
func sd8Exec(t *testing.T, h *harness.Harness, q string, args ...any) {
	t.Helper()
	_, err := h.App().DB().Exec(q, args...)
	require.NoError(t, err)
}
func sd8CMNR(t *testing.T, h *harness.Harness, u string) (string, string) {
	t.Helper()
	cm, nr := uuid.NewString(), uuid.NewString()
	sd8Exec(t, h, `INSERT INTO user_contact_methods(id,user_id,name,type,value) VALUES($1,$2,'SYNTHETIC_PRIVATE','EMAIL',$3)`, cm, u, uuid.NewString()+"@example.invalid")
	sd8Exec(t, h, `INSERT INTO user_notification_rules(id,user_id,contact_method_id) VALUES($1,$2,$3)`, nr, u, cm)
	return cm, nr
}
func sd8Query(user string, extra ...string) string {
	return `mutation{deleteAll(input:[` + strings.Join(append([]string{fmt.Sprintf(`{type:user,id:%q}`, user)}, extra...), ",") + `])}`
}

func TestUserDeleteAuditHTTPFoundation(t *testing.T) {
	for _, mode := range []string{"pure_unknown", "normal", "duplicate_missing", "member_denied", "orgadmin_denied", "cm", "nr", "cmnr", "late_uuid", "late_count", "self"} {
		t.Run(mode, func(t *testing.T) {
			h := sd1Harness(t)
			ikSetAuthority(t, h, "ORG_MEMBER", true)
			db := h.App().DB()
			u := sd7User(t, h)
			extra := []string{}
			if mode == "self" {
				u = h.UUID("user-a")
			} else if mode != "pure_unknown" {
				sd8Assign(t, h, u, harness.SmokeOrganizationID)
			}
			if mode == "member_denied" {
				ikSetAuthority(t, h, "ORG_MEMBER", false)
			}
			if mode == "orgadmin_denied" {
				ikSetAuthority(t, h, "ORG_ADMIN", false)
			}
			cm, nr := sd8CMNR(t, h, u)
			if mode == "cm" || mode == "cmnr" {
				extra = append(extra, fmt.Sprintf(`{type:contactMethod,id:%q}`, cm))
			}
			if mode == "nr" || mode == "cmnr" {
				extra = append(extra, fmt.Sprintf(`{type:notificationRule,id:%q}`, nr))
			}
			if mode == "duplicate_missing" {
				extra = append(extra, fmt.Sprintf(`{type:user,id:%q}`, u), fmt.Sprintf(`{type:user,id:%q}`, uuid.NewString()))
			}
			if mode == "late_uuid" {
				extra = append(extra, `{type:notificationRule,id:"invalid"}`)
			}
			if mode == "late_count" {
				for range 51 {
					extra = append(extra, fmt.Sprintf(`{type:contactMethod,id:%q}`, cm))
				}
			}
			query := sd8Query(u, extra...)
			mixed := mode == "cm" || mode == "nr" || mode == "cmnr"
			denied := strings.HasSuffix(mode, "denied") || strings.HasPrefix(mode, "late_")
			if denied || mixed || mode == "pure_unknown" || mode == "self" {
				r := sd1HTTP(t, h, query, "")
				require.NotEmpty(t, r.Errors)
				if mixed || mode == "pure_unknown" {
					require.Equal(t, "DELETION_UNAVAILABLE", r.Errors[0].Extensions["code"])
				}
				if mode == "self" {
					require.Equal(t, "DELETION_BLOCKED", r.Errors[0].Extensions["code"])
				}
				require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM users WHERE id=$1`, u))
				require.Equal(t, 1, serviceManagementCount(t, h, "user_contact_methods", cm))
				require.Equal(t, 1, serviceManagementCount(t, h, "user_notification_rules", nr))
				require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_delete_audit_events WHERE record_kind='success_witness'`))
				require.Zero(t, cmnrAuditCount(t, h, "success_witness"))
				if denied || mode == "pure_unknown" {
					return
				}
				if mixed {
					query = sd8Query(u)
				}
				if mode == "self" {
					sd8Exec(t, h, `DELETE FROM rotation_participants WHERE id=$1`, h.UUID("oncall-participant"))
				}
			}
			token := h.GraphQLToken(h.UUID("user-a"))
			query = nativeConfirmedQuery(t, h, h.UUID("user-a"), "USER", []string{u}, query)
			r := sd1HTTP(t, h, query, token)
			require.Empty(t, r.Errors)
			require.JSONEq(t, `{"deleteAll":true}`, string(r.Data))
			require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM users WHERE id=$1`, u))
			require.EqualValues(t, 1, sd8Scalar(t, h, `SELECT count(*) FROM user_delete_audit_events WHERE record_kind='success_witness'`))
			var actor, home string
			require.NoError(t, db.QueryRow(`SELECT actor_id,home_organization_id FROM user_delete_audit_events WHERE record_kind='success_witness'`).Scan(&actor, &home))
			require.Equal(t, h.UUID("user-a"), actor)
			require.Equal(t, harness.SmokeOrganizationID, home)
			require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_cmnr_delete_audit_events WHERE schema_version=2`))
			require.Zero(t, serviceManagementCount(t, h, "user_contact_methods", cm))
			require.Zero(t, serviceManagementCount(t, h, "user_notification_rules", nr))
			require.EqualValues(t, 2, sd8Scalar(t, h, `SELECT count(*) FROM user_delete_audit_effects WHERE (resource_type='contact_method' AND resource_key=$1) OR (resource_type='notification_rule' AND resource_key=$2)`, cm, nr))
			require.Zero(t, sd8Scalar(t, h, `SELECT count(*) FROM user_delete_audit_effects f JOIN user_cmnr_delete_audit_events c ON f.resource_type=c.root_type AND f.resource_key=c.root_id::text WHERE c.schema_version=2`))
			require.Equal(t, sd8Scalar(t, h, `SELECT effect_count FROM user_delete_audit_events WHERE record_kind='success_witness'`), sd8Scalar(t, h, `SELECT count(*) FROM user_delete_audit_effects`))
			if mode == "self" {
				status, _ := sd8HTTP(t, h, sd8Query(uuid.NewString()), token)
				require.Equal(t, 401, status)
			}
		})
	}
}
