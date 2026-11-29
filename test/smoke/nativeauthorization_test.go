package smoke

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/test/smoke/harness"
)

func nativePreview(t *testing.T, h *harness.Harness, actor, kind string, ids []string, first int, after string) (*graphql2.DeletionPreview, *harness.QLResponse) {
	t.Helper()
	targets := make([]string, 0, len(ids))
	for _, id := range ids {
		targets = append(targets, fmt.Sprintf(`{type:%s,id:%q}`, kind, id))
	}
	cursor := ""
	if after != "" {
		cursor = fmt.Sprintf(",after:%q", after)
	}
	response := h.GraphQLQueryUserT(t, actor, fmt.Sprintf(`query {
		deletionPreview(input:{operation:DELETE_RESOURCES,targets:[%s]},first:%d%s) {
			complete canProceed requiresConfirmation impactVersion
			targets { id organization { id } }
			impacts {
				edges { cursor node { edgeID policy target { id organization { id } }
					referencingResource { id organization { id } } owner { id organization { id } }
					affectedResource { id organization { id } } } }
				pageInfo { hasNextPage endCursor }
			}
		}
	}`, strings.Join(targets, ","), first, cursor))
	if len(response.Errors) != 0 {
		return nil, response
	}
	var data struct{ DeletionPreview *graphql2.DeletionPreview }
	require.NoError(t, json.Unmarshal(response.Data, &data))
	require.NotNil(t, data.DeletionPreview)
	return data.DeletionPreview, response
}

func nativeConfirmedQuery(t *testing.T, h *harness.Harness, actor, kind string, ids []string, mutation string) string {
	t.Helper()
	preview, response := nativePreview(t, h, actor, kind, ids, 100, "")
	require.Empty(t, response.Errors)
	require.True(t, preview.Complete)
	require.True(t, preview.CanProceed)
	require.NotEmpty(t, preview.ImpactVersion)
	seen := make(map[string]bool)
	page := preview
	for {
		for _, edge := range page.Impacts.Edges {
			require.False(t, seen[edge.Node.EdgeID], "duplicate impact in deletion preview")
			seen[edge.Node.EdgeID] = true
		}
		if !page.Impacts.PageInfo.HasNextPage {
			break
		}
		cursor := page.Impacts.PageInfo.EndCursor
		require.NotNil(t, cursor)
		require.NotEmpty(t, *cursor)
		page, response = nativePreview(t, h, actor, kind, ids, 100, *cursor)
		require.Empty(t, response.Errors)
		require.True(t, page.Complete)
		require.True(t, page.CanProceed)
		require.Equal(t, preview.ImpactVersion, page.ImpactVersion)
	}
	return nativeWithConfirmation(mutation, preview.ImpactVersion)
}

func nativeWithConfirmation(mutation, version string) string {
	return strings.TrimSuffix(mutation, ")}") + fmt.Sprintf(`,confirmation:{expectedImpactVersion:%q,acknowledgeImpacts:true})}`, version)
}

func nativeDelete(kind string, ids ...string) string {
	input := make([]string, 0, len(ids))
	for _, id := range ids {
		input = append(input, fmt.Sprintf(`{type:%s,id:%q}`, kind, id))
	}
	return `mutation{deleteAll(input:[` + strings.Join(input, ",") + `])}`
}

func nativeValidPreview(t *testing.T, h *harness.Harness, actor, kind string, ids []string, organizations map[string]string) *graphql2.DeletionPreview {
	t.Helper()
	p, response := nativePreview(t, h, actor, kind, ids, 1, "")
	require.Empty(t, response.Errors)
	require.True(t, p.Complete)
	require.True(t, p.CanProceed)
	require.NotEmpty(t, p.ImpactVersion)
	require.Len(t, p.Targets, len(ids))
	for _, target := range p.Targets {
		require.NotNil(t, target.Organization)
		require.Equal(t, organizations[target.ID], target.Organization.ID)
	}

	// Verify the complete impact list, including edges past the first page.
	first := p
	edges := map[string]bool{}
	for {
		for _, edge := range p.Impacts.Edges {
			require.False(t, edges[edge.Node.EdgeID], "impact repeated across pages")
			edges[edge.Node.EdgeID] = true
			require.NotNil(t, edge.Node.Target.Organization)
			for _, associated := range []*graphql2.DeletionResource{edge.Node.ReferencingResource, edge.Node.Owner, edge.Node.AffectedResource} {
				if associated != nil {
					require.NotNil(t, associated.Organization)
					require.Equal(t, edge.Node.Target.Organization.ID, associated.Organization.ID)
				}
			}
		}
		if !p.Impacts.PageInfo.HasNextPage {
			break
		}
		require.NotNil(t, p.Impacts.PageInfo.EndCursor)
		p, response = nativePreview(t, h, actor, kind, ids, 1, *p.Impacts.PageInfo.EndCursor)
		require.Empty(t, response.Errors)
		require.Equal(t, first.ImpactVersion, p.ImpactVersion)
	}
	all, response := nativePreview(t, h, actor, kind, ids, 100, "")
	require.Empty(t, response.Errors)
	require.False(t, all.Impacts.PageInfo.HasNextPage)
	require.Len(t, all.Impacts.Edges, len(edges))
	for _, edge := range all.Impacts.Edges {
		require.True(t, edges[edge.Node.EdgeID])
	}
	return all
}

type nativePair struct {
	cm, nr, owner, org string
	subjectID          int64
}

func nativePairInOrg(t *testing.T, a productAuditFixtureApp, owner, org, existingCM string) nativePair {
	t.Helper()
	if existingCM == "" {
		existingCM = uuid.NewString()
		a.exec(t, `INSERT INTO user_contact_methods(id,user_id,type,name,value,private) VALUES($1,$2,'EMAIL','Native contact',$3,true)`, existingCM, owner, uuid.NewString()+"@example.invalid")
	}
	a.exec(t, `UPDATE user_contact_methods SET pending=false WHERE id=$1`, existingCM)
	nr := uuid.NewString()
	a.exec(t, `INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes) VALUES($1,$2,$3,0)`, nr, owner, existingCM)
	return nativePair{cm: existingCM, nr: nr, owner: owner, org: org}
}

func nativePairs(t *testing.T, a productAuditFixtureApp, crossOrg bool) []nativePair {
	t.Helper()
	ownerB, orgB := a.UUID("second-owner"), a.org
	if crossOrg {
		orgB = a.UUID("org-b")
		a.exec(t, `UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`, ownerB, orgB)
	}
	return []nativePair{
		nativePairInOrg(t, a, a.member, a.org, a.UUID("cm-a")),
		nativePairInOrg(t, a, ownerB, orgB, a.UUID("cm-b")),
	}
}

func nativePairIDs(pairs []nativePair, cm bool) ([]string, map[string]string) {
	ids := make([]string, 0, len(pairs))
	orgs := make(map[string]string)
	for _, pair := range pairs {
		id := pair.nr
		if cm {
			id = pair.cm
		}
		ids = append(ids, id)
		orgs[id] = pair.org
	}
	return ids, orgs
}

func nativeCMNRWitness(t *testing.T, a productAuditFixtureApp, pair nativePair, cm bool, actor, home string) string {
	t.Helper()
	id, parent, operation := pair.nr, pair.cm, "notification_rule.delete"
	if cm {
		id, parent, operation = pair.cm, "", "contact_method.delete"
	}
	var attempt string
	var valid bool
	require.NoError(t, a.db.QueryRowContext(t.Context(), `
		SELECT attempt_id, actor_kind='human' AND actor_id=$2 AND home_organization_id=$3
			AND authority_source='current_local_user_organization_at_admission' AND authority_role='platform_admin'
			AND target_organization_id=$4 AND root_owner_user_id=$5 AND coalesce(parent_cm_id::text,'')=$6
			AND operation=$7 AND outcome='committed' AND reason_code='deleted'
			AND provenance='EXPLICIT' AND deletion_mechanism='explicit_sql'
			AND request_id IS NOT NULL AND execution_id IS NOT NULL
		FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`,
		id, actor, home, pair.org, pair.owner, parent, operation).Scan(&attempt, &valid))
	require.True(t, valid)
	if cm {
		require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_contact_methods WHERE id=$1`, pair.cm))
		require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `
			SELECT count(*) FROM user_cmnr_delete_audit_events a CROSS JOIN LATERAL jsonb_array_elements(a.effects) effect
			WHERE a.root_id=$1 AND a.record_kind='success_witness' AND effect->>'resource_type'='notification_rule'
				AND effect->>'resource_uuid'=$2 AND effect->>'owner_user_id'=$3 AND effect->>'target_organization_id'=$4
				AND effect->>'provenance'='IMPLICIT_FK_CASCADE'`, pair.cm, pair.nr, pair.owner, pair.org))
		require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM auth_subjects WHERE id=$1`, pair.subjectID))
		require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `SELECT count(*) FROM users WHERE id=$1 AND alert_status_log_contact_method_id IS NULL`, pair.owner))
		require.EqualValues(t, 2, sd8Scalar(t, a.Harness, `
			SELECT count(*) FROM user_cmnr_delete_audit_events a CROSS JOIN LATERAL jsonb_array_elements(a.effects) effect
			WHERE a.root_id=$1 AND a.record_kind='success_witness' AND effect->>'owner_user_id'=$2
				AND effect->>'target_organization_id'=$3 AND (
				(effect->>'resource_type'='auth_subject' AND (effect->>'resource_numeric_id')::bigint=$4
					AND effect->>'provenance'='IMPLICIT_FK_CASCADE')
				OR (effect->>'resource_type'='user_status_contact_setting' AND effect->>'resource_uuid'=$2
					AND effect->>'provenance'='IMPLICIT_FK_SET_NULL'))`, pair.cm, pair.owner, pair.org, pair.subjectID))
		require.EqualValues(t, 3, sd8Scalar(t, a.Harness, `
			SELECT jsonb_array_length(effects) FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'`, pair.cm))
	} else {
		require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_contact_methods WHERE id=$1 AND user_id=$2 AND private`, pair.cm, pair.owner))
	}
	require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_notification_rules WHERE id=$1`, pair.nr))
	return attempt
}

func TestNativeAuthorizationCMNR(t *testing.T) {
	for _, kind := range []struct{ preview, mutation, audit string }{
		{"CONTACT_METHOD", "contactMethod", "A45"},
		{"NOTIFICATION_RULE", "notificationRule", "A46"},
	} {
		for _, mode := range []string{"home_batch", "normal_pa", "normal_pa_two_foreign", "default_pa"} {
			t.Run(kind.audit+"/"+mode, func(t *testing.T) {
				a := newProductAuditFixture(t)
				cm := kind.audit == "A45"
				pairs := nativePairs(t, a, mode != "home_batch")
				if mode == "normal_pa_two_foreign" {
					org := a.UUID("native-org-c")
					a.exec(t, `INSERT INTO organizations(id,canonical_name,display_name,classification)
						VALUES($1,'native-test-c','Native C','NORMAL')`, org)
					a.exec(t, `INSERT INTO normal_organizations(organization_id,corporate_mapping_key,iana_time_zone)
						VALUES($1,'native-test-c','Etc/UTC')`, org)
					a.exec(t, `UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`,
						pairs[0].owner, org)
					pairs[0].org = org
				}
				if cm {
					for i := range pairs {
						pair := &pairs[i]
						require.NoError(t, a.db.QueryRowContext(t.Context(), `
							INSERT INTO auth_subjects(provider_id,subject_id,user_id,cm_id)
							VALUES('synthetic-native-delete',$1,$2,$3) RETURNING id`,
							uuid.NewString(), pair.owner, pair.cm).Scan(&pair.subjectID))
						a.exec(t, `UPDATE users SET alert_status_log_contact_method_id=$2 WHERE id=$1`, pair.owner, pair.cm)
					}
				}
				home := a.org
				if mode == "default_pa" {
					sd8DefaultAssignment(t, a.Harness, a.pa)
					home = organization.DefaultOrganizationID
				}
				ids, organizations := nativePairIDs(pairs, cm)
				p := nativeValidPreview(t, a.Harness, a.pa, kind.preview, ids, organizations)
				require.True(t, p.RequiresConfirmation)
				slices.Reverse(ids)
				reordered, response := nativePreview(t, a.Harness, a.pa, kind.preview, ids, 100, "")
				require.Empty(t, response.Errors)
				require.Equal(t, p.ImpactVersion, reordered.ImpactVersion)

				// Retain duplicate and missing raw selectors while binding the
				// confirmation to the canonical existing target set.
				raw := append(slices.Clone(ids), ids[0], uuid.NewString())
				response = a.GraphQLQueryUserT(t, a.pa, nativeWithConfirmation(nativeDelete(kind.mutation, raw...), p.ImpactVersion))
				require.Empty(t, response.Errors)
				require.JSONEq(t, `{"deleteAll":true}`, string(response.Data))
				require.Equal(t, nativeCMNRWitness(t, a, pairs[0], cm, a.pa, home), nativeCMNRWitness(t, a, pairs[1], cm, a.pa, home))
				require.Equal(t, 2, cmnrAuditCount(t, a.Harness, "success_witness"))
				require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `
					SELECT count(DISTINCT (request_id,execution_id,attempt_id))
					FROM user_cmnr_delete_audit_events WHERE record_kind='success_witness'`))
				require.NotContains(t, cmnrAuditRows(t, a.Harness), "@example.invalid")
			})
		}
	}
}

func TestNativeAuthorizationForeignAudit(t *testing.T) {
	for _, tc := range []struct {
		row, previewKind, mutationKind, table, auditTable, auditID string
	}{
		{"A47", "SERVICE", "service", "services", "service_delete_audit_events", "service_id"},
		{"A48", "ESCALATION_POLICY", "escalationPolicy", "escalation_policies", "escalation_policy_delete_audit_events", "root_id"},
		{"A49", "SCHEDULE", "schedule", "schedules", "schedule_rotation_delete_audit_events", "root_id"},
		{"A50", "ROTATION", "rotation", "rotations", "schedule_rotation_delete_audit_events", "root_id"},
		{"A51", "INTEGRATION_KEY", "integrationKey", "integration_keys", "integration_key_delete_audit_events", "root_resource_id"},
		{"A52", "USER", "user", "users", "user_delete_audit_events", "root_id"},
	} {
		t.Run(tc.row, func(t *testing.T) {
			a := newProductAuditFixture(t)
			org := a.UUID("org-b")
			id := uuid.NewString()
			safeID, cm, nr := "", "", ""
			switch tc.row {
			case "A47":
				id = a.UUID("service-b")
			case "A48":
				id = sd5EP(t, a.Harness, org)
			case "A49":
				id = sd6Root(t, a.Harness, "schedule", org)
			case "A50":
				id = sd6Root(t, a.Harness, "rotation", org)
			case "A51":
				key, safe := sd3Key(t, a.Harness, a.UUID("service-b"))
				id, safeID = key.String(), safe.String()
			case "A52":
				id = a.UUID("second-owner")
				a.exec(t, `UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`, id, org)
				pair := nativePairInOrg(t, a, id, org, a.UUID("cm-b"))
				cm, nr = pair.cm, pair.nr
			}
			if safeID == "" {
				safeID = id
			}
			p := nativeValidPreview(t, a.Harness, a.pa, tc.previewKind, []string{safeID}, map[string]string{safeID: org})
			response := a.GraphQLQueryUserT(t, a.pa, nativeWithConfirmation(nativeDelete(tc.mutationKind, id), p.ImpactVersion))
			require.Empty(t, response.Errors)
			require.JSONEq(t, `{"deleteAll":true}`, string(response.Data))
			require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM `+tc.table+` WHERE id=$1`, id))
			require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `
				SELECT count(*) FROM `+tc.auditTable+` WHERE `+tc.auditID+`=$1 AND actor_id=$2 AND home_organization_id=$3
					AND target_organization_id=$4 AND authority_role='platform_admin' AND outcome='committed'
					AND authority_source='current_local_user_organization_at_admission' AND request_id IS NOT NULL AND attempt_id IS NOT NULL`,
				safeID, a.pa, a.org, org))
			if tc.row == "A51" {
				require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `SELECT count(*) FROM integration_key_delete_audit_events
					WHERE root_resource_id=$1 AND parent_service_id=$2 AND record_kind='success_witness'`, safeID, a.UUID("service-b")))
				require.NotContains(t, sd4Rows(t, a.Harness), id)
			}
			if tc.row == "A52" {
				require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_contact_methods WHERE id=$1`, cm))
				require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_notification_rules WHERE id=$1`, nr))
				require.EqualValues(t, 2, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_delete_audit_effects
					WHERE resource_key IN ($1,$2) AND resource_type IN ('contact_method','notification_rule')`, cm, nr))
			}
		})
	}
}

func TestNativeAuthorizationCMNRRollback(t *testing.T) {
	for _, kind := range []struct{ preview, mutation string }{
		{"CONTACT_METHOD", "contactMethod"},
		{"NOTIFICATION_RULE", "notificationRule"},
	} {
		t.Run(kind.mutation, func(t *testing.T) {
			a := newProductAuditFixture(t)
			a.IgnoreErrorsWith("deleteAll transaction failed")
			cm := kind.mutation == "contactMethod"
			pairs := nativePairs(t, a, true)
			ids, orgs := nativePairIDs(pairs, cm)
			input := nativeDelete(kind.mutation, ids...)
			p := nativeValidPreview(t, a.Harness, a.pa, kind.preview, ids, orgs)
			confirmed := nativeWithConfirmation(input, p.ImpactVersion)
			before := cmnrSnapshot(t, a.db)
			unchanged := func() {
				t.Helper()
				require.Equal(t, before, cmnrSnapshot(t, a.db))
				require.Zero(t, cmnrAuditCount(t, a.Harness, "success_witness"))
			}

			for _, actor := range []string{a.member, a.oa} {
				_, response := nativePreview(t, a.Harness, actor, kind.preview, ids, 20, "")
				require.NotEmpty(t, response.Errors)
				require.NotContains(t, string(response.Data), pairs[1].org)
				response = a.GraphQLQueryUserT(t, actor, confirmed)
				require.NotEmpty(t, response.Errors)
				unchanged()
			}
			response := a.GraphQLQueryUserT(t, a.pa, input)
			require.NotEmpty(t, response.Errors)
			require.Equal(t, "DELETION_CONFIRMATION_REQUIRED", response.Errors[0].Extensions.Code)
			for _, noOp := range []string{nativeDelete(kind.mutation), nativeDelete(kind.mutation, uuid.NewString())} {
				response := a.GraphQLQueryUserT(t, a.pa, noOp)
				require.Empty(t, response.Errors)
				require.JSONEq(t, `{"deleteAll":true}`, string(response.Data))
			}
			tooMany := make([]string, 51)
			for i := range tooMany {
				tooMany[i] = uuid.NewString()
			}
			_, response = nativePreview(t, a.Harness, a.pa, kind.preview, tooMany, 20, "")
			require.NotEmpty(t, response.Errors)
			require.Equal(t, "DELETION_PREVIEW_LIMIT_EXCEEDED", response.Errors[0].Extensions.Code)
			require.NotEmpty(t, a.GraphQLQueryUserT(t, a.pa, nativeDelete(kind.mutation, tooMany...)).Errors)
			unchanged()

			// A separate transaction can change the owner scope after Preview.
			// While it holds the assignment lock either selector order fails
			// closed. Once committed, the original confirmation is stale.
			tx, err := a.db.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			_, err = tx.ExecContext(t.Context(), `UPDATE user_organization_assignments SET effective_organization_id=$2,effective_normal_organization_id=$2 WHERE user_id=$1`,
				pairs[1].owner, a.org)
			require.NoError(t, err)
			for _, ordered := range [][]string{ids, {ids[1], ids[0]}} {
				response := a.GraphQLQueryUserT(t, a.pa, nativeWithConfirmation(nativeDelete(kind.mutation, ordered...), p.ImpactVersion))
				require.NotEmpty(t, response.Errors)
				require.Equal(t, "DELETION_UNAVAILABLE", response.Errors[0].Extensions.Code)
				unchanged()
			}
			require.NoError(t, tx.Commit())
			response = a.GraphQLQueryUserT(t, a.pa, confirmed)
			require.NotEmpty(t, response.Errors)
			require.Equal(t, "DELETION_DEPENDENCY_CHANGED", response.Errors[0].Extensions.Code)
			unchanged()

			// An actual Default target is ineligible even for an admitted PA.
			sd8DefaultAssignment(t, a.Harness, pairs[1].owner)
			_, response = nativePreview(t, a.Harness, a.pa, kind.preview, ids, 20, "")
			require.NotEmpty(t, response.Errors)
			require.NotEmpty(t, a.GraphQLQueryUserT(t, a.pa, confirmed).Errors)
			unchanged()
			a.exec(t, `UPDATE user_organization_assignments SET effective_organization_id=$2,
				effective_organization_classification='NORMAL',effective_normal_organization_id=$2,organization_role='ORG_MEMBER',
				mapping_outcome='EXACTLY_ONE',matched_count=1 WHERE user_id=$1`, pairs[1].owner, pairs[1].org)

			// Reject the second success append after real business DML. The
			// whole batch and the first success append must roll back together.
			fresh := nativeValidPreview(t, a.Harness, a.pa, kind.preview, ids, orgs)
			a.exec(t, fmt.Sprintf(`CREATE FUNCTION native_auth_reject_append() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN IF NEW.record_kind='success_witness' AND NEW.root_id='%s' THEN
					RAISE EXCEPTION 'synthetic_success_append_rejected';
				END IF; RETURN NEW; END $$;
				CREATE TRIGGER native_auth_reject_append BEFORE INSERT ON user_cmnr_delete_audit_events
				FOR EACH ROW EXECUTE FUNCTION native_auth_reject_append()`, max(ids[0], ids[1])))
			response = a.GraphQLQueryUserT(t, a.pa, nativeWithConfirmation(input, fresh.ImpactVersion))
			require.NotEmpty(t, response.Errors)
			unchanged()
			require.Positive(t, sd8Scalar(t, a.Harness, `
				SELECT count(*) FROM user_cmnr_delete_audit_events WHERE record_kind='attempt_observation'
					AND actor_id=$1 AND home_organization_id=$2 AND authority_role='platform_admin'
					AND reason_code='audit_write_failed'`, a.pa, a.org))
		})
	}
}

func TestNativeAuthorizationForeignBlocked(t *testing.T) {
	a := newProductAuditFixture(t)
	id := a.UUID("service-b")
	sd3Alert(t, a.Harness, id, "active")
	p, response := nativePreview(t, a.Harness, a.pa, "SERVICE", []string{id}, 20, "")
	require.Empty(t, response.Errors)
	require.True(t, p.Complete)
	require.False(t, p.CanProceed)
	response = a.GraphQLQueryUserT(t, a.pa, nativeWithConfirmation(nativeDelete("service", id), p.ImpactVersion))
	require.NotEmpty(t, response.Errors)
	require.Equal(t, "DELETION_BLOCKED", response.Errors[0].Extensions.Code)
	require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `SELECT count(*) FROM services WHERE id=$1`, id))
	require.Zero(t, sd1Count(t, a.Harness, "committed"))
}

func TestNativeAuthorizationOwnerSelfService(t *testing.T) {
	a := newProductAuditFixture(t)
	owner := a.member
	nrPair := nativePairInOrg(t, a, owner, a.org, a.UUID("cm-a"))
	cmPair := nativePairInOrg(t, a, owner, a.org, "")
	// Neither of the owner's two immediate rules can keep the route active
	// when both are selected together. A full-batch Preview must warn.
	batch, response := nativePreview(t, a.Harness, owner, "NOTIFICATION_RULE", []string{nrPair.nr, cmPair.nr}, 20, "")
	require.Empty(t, response.Errors)
	require.True(t, batch.RequiresConfirmation)
	response = a.GraphQLQueryUserT(t, owner, nativeDelete("notificationRule", nrPair.nr, cmPair.nr))
	require.NotEmpty(t, response.Errors)
	require.Equal(t, "DELETION_CONFIRMATION_REQUIRED", response.Errors[0].Extensions.Code)

	for _, target := range []struct{ preview, mutation, id string }{
		{"NOTIFICATION_RULE", "notificationRule", nrPair.nr},
		{"CONTACT_METHOD", "contactMethod", cmPair.cm},
	} {
		query := nativeConfirmedQuery(t, a.Harness, owner, target.preview, []string{target.id}, nativeDelete(target.mutation, target.id))
		response := a.GraphQLQueryUserT(t, owner, query)
		require.Empty(t, response.Errors)
		require.JSONEq(t, `{"deleteAll":true}`, string(response.Data))
		require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `
			SELECT count(*) FROM user_cmnr_delete_audit_events WHERE root_id=$1 AND record_kind='success_witness'
				AND actor_id=$2 AND root_owner_user_id=$2 AND home_organization_id=$3 AND target_organization_id=$3
				AND authority_role='org_member' AND outcome='committed'`, target.id, owner, a.org))
	}
	require.EqualValues(t, 1, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_contact_methods WHERE id=$1 AND user_id=$2`, nrPair.cm, owner))
	require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_contact_methods WHERE id=$1`, cmPair.cm))
	require.Zero(t, sd8Scalar(t, a.Harness, `SELECT count(*) FROM user_notification_rules WHERE id IN ($1,$2)`, nrPair.nr, cmPair.nr))
}
