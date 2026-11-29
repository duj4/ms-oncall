package smoke

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/organization"
)

// Signed requests and real PostgreSQL writes exercise the authority-to-audit
// handoff. The fixture exposes only transaction outcomes and safe identifiers.
func TestProductAuditCreateFailureIdentity(t *testing.T) {
	a := newProductAuditFixture(t)
	other := a.UUID("second-owner")
	otherCM := a.UUID("cm-b")
	otherOrg := a.UUID("org-b")
	cm := a.UUID("cm-a")
	a.exec(t, `UPDATE user_organization_assignments SET
		effective_organization_id=$2,effective_organization_classification='DEFAULT',
		effective_normal_organization_id=NULL,organization_role='NONE',mapping_outcome='ZERO',matched_count=0
		WHERE user_id=$1`, a.pa, organization.DefaultOrganizationID)
	a.exec(t, `UPDATE user_organization_assignments
		SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`, other, otherOrg)

	const password = "D09-create-identity-synthetic-password!"
	const subject = "D09-create-identity-synthetic-subject"
	const provider = "d09-create-identity-synthetic-provider"
	const username = "d09-create-identity"
	rule := func(user, contact string, delay int) string {
		return fmt.Sprintf(`mutation { createUserNotificationRule(input:{userID:%q,contactMethodID:%q,delayMinutes:%d}){id} }`, user, contact, delay)
	}
	basic := func(user, login string) string {
		return fmt.Sprintf(`mutation { createBasicAuth(input:{userID:%q,username:%q,password:%q}) }`, user, login, password)
	}
	authSubject := func(user, externalSubject string) string {
		return fmt.Sprintf(`mutation { addAuthSubject(input:{userID:%q,providerID:%q,subjectID:%q}) }`, user, provider, externalSubject)
	}

	a.exec(t, `CREATE FUNCTION d09_create_reject_business() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='D09 synthetic business rejection';
	END $$;
	CREATE FUNCTION d09_create_reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$
	DECLARE business_present boolean;
	BEGIN
		IF NEW.outcome='committed' AND NEW.operation=TG_ARGV[0] THEN
			IF NEW.target_sequence_id IS NULL THEN
				EXECUTE format('SELECT EXISTS (SELECT FROM %I WHERE id=$1 AND user_id=$2)', TG_ARGV[1])
					INTO business_present USING NEW.target_id, NEW.target_owner_id;
			ELSE
				EXECUTE format('SELECT EXISTS (SELECT FROM %I WHERE id=$1 AND user_id=$2)', TG_ARGV[1])
					INTO business_present USING NEW.target_sequence_id, NEW.target_owner_id;
			END IF;
			IF business_present THEN
				RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='D09 synthetic audit rejection';
			END IF;
		END IF;
		RETURN NEW;
	END $$`)

	for _, tc := range []struct {
		name, op, table           string
		actor, home, authority    string
		mutation, denied, invalid string
		target, parent            string
		validationBeforeAuthority bool
	}{
		{"NotificationRule", "notification_rule.create", "user_notification_rules",
			a.member, a.org, "org_member", rule(a.member, cm, 2), rule(other, otherCM, 2), rule(a.member, cm, -1),
			"", cm, true},
		{"BasicAuth", "basic_auth.create", "auth_basic_users",
			a.pa, organization.DefaultOrganizationID, "platform_admin", basic(a.member, username), basic(a.pa, username), basic(a.member, ""),
			a.member, "", false},
		{"AuthSubject", "auth_subject.add", "auth_subjects",
			a.pa, organization.DefaultOrganizationID, "platform_admin", authSubject(a.member, subject), authSubject(a.pa, subject), authSubject(a.member, ""),
			a.member, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The known parent for a Notification Rule is the Contact Method.
			// The known target for credentials is the existing User.
			rowCount := func(want string) {
				t.Helper()
				query := `SELECT count(*)::text FROM ` + tc.table
				var args []any
				if tc.table == "auth_subjects" {
					query += ` WHERE provider_id=$1`
					args = append(args, provider)
				}
				require.Equal(t, want, a.persistedID(t, query, args...))
			}
			check := func(outcome, reason, id, parent, owner, org string, sequence int64) {
				t.Helper()
				require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM product_audit_events
					WHERE operation=$1 AND actor_id=$2 AND outcome=$3 AND reason_code=$4
					AND actor_kind='human' AND actor_home_organization_id=$5 AND authority_role=$6
					AND authority_source='current_local_user_organization_at_admission'
					AND request_id IS NOT NULL AND attempt_id IS NOT NULL
					AND target_id IS NOT DISTINCT FROM nullif($7,'')::uuid
					AND parent_id IS NOT DISTINCT FROM nullif($8,'')::uuid
					AND target_owner_id IS NOT DISTINCT FROM nullif($9,'')::uuid
					AND target_organization_id IS NOT DISTINCT FROM nullif($10,'')::uuid
					AND target_sequence_id IS NOT DISTINCT FROM nullif($11::bigint,0)`,
					tc.op, tc.actor, outcome, reason, tc.home, tc.authority, id, parent, owner, org, sequence), reason)
			}
			reject := func(mutation string, markers ...string) {
				t.Helper()
				result := a.GraphQLQueryUserT(t, tc.actor, mutation)
				require.NotEmpty(t, result.Errors)
				wire, err := json.Marshal(result.Errors)
				require.NoError(t, err)
				for _, marker := range append(markers, password, subject, provider, username, "D09 synthetic") {
					require.False(t, strings.Contains(string(wire), marker), "private detail in GraphQL error")
				}
				rowCount("0")
			}

			reject(tc.denied, other, otherOrg, otherCM)
			check("denied", "authority_denied", "", "", "", "", 0)

			reject(tc.invalid)
			if tc.validationBeforeAuthority {
				check("validation_failed", "invalid_fields", "", "", "", "", 0)
			} else {
				check("validation_failed", "invalid_fields", tc.target, tc.parent, a.member, a.org, 0)
			}

			a.exec(t, `CREATE TRIGGER d09_create_reject_business AFTER INSERT ON `+tc.table+
				` FOR EACH ROW EXECUTE FUNCTION d09_create_reject_business()`)
			expectBusinessError := a.ExpectBackendError("GraphQL operation failed")
			reject(tc.mutation)
			expectBusinessError()
			check("tx_failed", "write_failed", tc.target, tc.parent, a.member, a.org, 0)
			a.exec(t, `DROP TRIGGER d09_create_reject_business ON `+tc.table)

			a.exec(t, fmt.Sprintf(`CREATE TRIGGER d09_create_reject_audit BEFORE INSERT ON product_audit_events
				FOR EACH ROW EXECUTE FUNCTION d09_create_reject_audit('%s','%s')`, tc.op, tc.table))
			expectAuditError := a.ExpectBackendError("product audit persistence unavailable")
			reject(tc.mutation)
			expectAuditError()
			check("tx_failed", "audit_write_failed", tc.target, tc.parent, a.member, a.org, 0)
			a.exec(t, `DROP TRIGGER d09_create_reject_audit ON product_audit_events`)

			a.mutate(t, tc.actor, tc.name, "%s", tc.mutation)
			rowCount("1")
			// Bind the success witness to the actual stored row.
			var seq int64
			id := tc.target
			if id != "" {
				query := `SELECT id FROM ` + tc.table + ` WHERE user_id=$1`
				args := []any{a.member}
				if tc.table == "auth_subjects" {
					query += ` AND provider_id=$2 AND subject_id=$3`
					args = append(args, provider, subject)
				}
				require.NoError(t, a.db.QueryRowContext(t.Context(), query, args...).Scan(&seq))
				require.Positive(t, seq)
			} else {
				id = a.persistedID(t, `SELECT id FROM user_notification_rules WHERE contact_method_id=$1 AND user_id=$2`, cm, a.member)
			}
			check("committed", "applied", id, tc.parent, a.member, a.org, seq)
			require.Equal(t, "5", a.persistedID(t, `SELECT count(*)::text FROM product_audit_events WHERE operation=$1`, tc.op))

			raw := a.persistedID(t, `SELECT jsonb_agg(to_jsonb(e))::text FROM product_audit_events e WHERE operation=$1`, tc.op)
			for _, marker := range []string{password, subject, provider, username, other, otherCM, otherOrg} {
				require.False(t, strings.Contains(raw, marker), "private detail in persisted audit")
			}
		})
	}
}
