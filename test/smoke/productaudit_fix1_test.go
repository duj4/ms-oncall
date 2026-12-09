package smoke

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/permission"
)

func TestProductAuditHistoryDeletionEdges(t *testing.T) {
	a := newProductAuditFixture(t)
	service := a.UUID("service-a")
	legacyID, newID, cascadeID, unknownID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	a.exec(t, `INSERT INTO integration_keys(id,type,name,service_id) VALUES($1,'generic','legacy audit edge',$3),($2,'generic','new audit edge',$3),($4,'generic','legacy cascade edge',$3)`, legacyID, newID, service, cascadeID)
	legacyAudit := a.persistedID(t, `SELECT audit_resource_id FROM integration_keys WHERE id=$1`, legacyID)
	newAudit := a.persistedID(t, `SELECT audit_resource_id FROM integration_keys WHERE id=$1`, newID)
	a.exec(t, `INSERT INTO alerts(id,service_id,summary,status,dedup_key) VALUES(4123,$1,'Closed audit link','closed',NULL)`, service)
	a.exec(t, `INSERT INTO alert_logs(alert_id,event,message,sub_type,sub_integration_key_id,sub_integration_key_audit_id)
    VALUES(4123,'created','','integration_key',$1,NULL),(4123,'closed','','integration_key',NULL,$2),
    (4123,'created','','integration_key',$3,NULL),(4123,'created','','integration_key',$4,NULL)`, legacyID, newAudit, cascadeID, unknownID)
	ctx := permission.SystemContext(t.Context(), "ProductAuditHistory")
	assertSubjects := func(afterDelete bool) {
		t.Helper()
		store := a.App().AlertLogStore
		rows, err := store.Search(ctx, &alertlog.SearchOptions{FilterAlertIDs: []int{4123}})
		require.NoError(t, err)
		require.Len(t, rows, 4)
		require.Equal(t, "", rows[0].Subject().ID, "missing mapping stays unknown")
		require.Equal(t, legacyAudit, rows[3].Subject().ID, "old History keeps the safe identity")
		require.Equal(t, newAudit, rows[2].Subject().ID, "new History has the same safe identity semantics")
		for _, row := range rows {
			require.NotContains(t, []string{legacyID, newID, cascadeID, unknownID}, row.Subject().ID)
		}
		if afterDelete {
			require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM alert_logs
			  WHERE alert_id=4123 AND sub_integration_key_audit_id=$1 AND sub_integration_key_id IS NULL
			  AND audit_target_organization_id IS NULL AND product_audit IS NULL AND event='created'`, legacyAudit))
		}
	}
	assertSubjects(false)
	apply := func(kind, id, selection string) {
		t.Helper()
		q := fmt.Sprintf(`query{ p:deletionPreview(input:{operation:DELETE_RESOURCES,targets:[{type:%s,id:%q}]}){complete canProceed impactVersion impacts{edges{node{relation}}}}}`, kind, id)
		resp := a.GraphQLQueryUserT(t, a.oa, q)
		require.Empty(t, resp.Errors)
		var out struct {
			P struct {
				Complete, CanProceed bool
				ImpactVersion        string
			}
		}
		require.NoError(t, json.Unmarshal(resp.Data, &out))
		require.True(t, out.P.Complete)
		require.True(t, out.P.CanProceed)
		require.NotEmpty(t, out.P.ImpactVersion)
		require.NotContains(t, string(resp.Data), legacyID)
		require.NotContains(t, string(resp.Data), newID)
		require.NotContains(t, string(resp.Data), cascadeID)
		a.mutate(t, a.oa, kind, `mutation{deleteAll(input:[%s],confirmation:{expectedImpactVersion:%q,acknowledgeImpacts:true})}`,
			selection, out.P.ImpactVersion)
	}
	apply("INTEGRATION_KEY", newAudit, fmt.Sprintf(`{type:integrationKey,id:%q}`, newAudit))
	require.Equal(t, "0", a.persistedID(t, `SELECT count(*)::text FROM integration_keys WHERE audit_resource_id=$1`, newAudit))
	require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM integration_key_delete_audit_events
    WHERE root_resource_id=$1 AND outcome='committed' AND record_kind='success_witness' AND target_organization_id=$2`, newAudit, a.org))
	require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM alert_logs WHERE sub_integration_key_audit_id=$1`, newAudit))
	apply("INTEGRATION_KEY", legacyAudit, fmt.Sprintf(`{type:integrationKey,id:%q}`, legacyAudit))
	assertSubjects(true)
	visible := a.GraphQLQueryUserT(t, a.oa, `query{alert(id:4123){recentEvents{nodes{message}}}}`)
	require.Empty(t, visible.Errors)
	for _, raw := range []string{legacyID, newID, cascadeID, unknownID} {
		require.NotContains(t, string(visible.Data), raw)
	}
	apply("SERVICE", service, fmt.Sprintf(`{type:service,id:%q}`, service))
	require.Equal(t, "0", a.persistedID(t, `SELECT count(*)::text FROM services WHERE id=$1`, service))
	require.Equal(t, "0", a.persistedID(t, `SELECT count(*)::text FROM integration_keys WHERE id=$1`, cascadeID))
	require.Equal(t, "1", a.persistedID(t, `SELECT count(*)::text FROM service_delete_audit_events
    WHERE service_id=$1 AND outcome='committed' AND target_organization_id=$2`, service, a.org))
}

func TestProductAuditCreateFavorites(t *testing.T) {
	a := newProductAuditFixture(t)
	cases := []struct {
		op, kind, stmt, table, column, actor string
	}{
		{"service", "service", fmt.Sprintf(`mutation{createService(input:{name:%%q,escalationPolicyID:%q%%s}){id}}`, a.UUID("policy-a")), "services", "tgt_service_id", a.oa},
		{"policy", "escalation_policy", `mutation{createEscalationPolicy(input:{name:%q%s}){id}}`, "escalation_policies", "tgt_escalation_policy_id", a.oa},
		{"schedule", "schedule", `mutation{createSchedule(input:{name:%q,timeZone:"UTC"%s}){id}}`, "schedules", "tgt_schedule_id", a.oa},
		{"rotation", "rotation", fmt.Sprintf(`mutation{createRotation(input:{name:%%q,timeZone:"UTC",type:daily,start:%q,userIDs:[%q]%%s}){id}}`, a.Now().Format(time.RFC3339), a.member), "rotations", "tgt_rotation_id", a.oa},
		{"user", "user", `mutation{createUser(input:{username:%q,password:"D09-FIX1-Synthetic-PW-Hold-2026!"%s}){id}}`, "users", "tgt_user_id", a.pa},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			for _, mode := range []struct {
				suffix, input string
				count         string
			}{
				{"true", ",favorite:true", "1"},
				{"false", ",favorite:false", "0"},
				{"default", "", "0"},
			} {
				name := "audit-fix1-" + tc.op + "-" + mode.suffix
				a.mutate(t, tc.actor, tc.op, tc.stmt, name, mode.input)
				id := a.persistedID(t, "SELECT id FROM "+tc.table+" WHERE name=$1", name)
				if mode.suffix == "true" {
					a.mutate(t, tc.actor, "set existing favorite", `mutation{setFavorite(input:{target:{type:%s,id:%q},favorite:true})}`, map[string]string{"escalation_policy": "escalationPolicy", "service": "service", "schedule": "schedule", "rotation": "rotation", "user": "user"}[tc.kind], id)
				}
				require.Equal(t, mode.count, a.persistedID(t, `SELECT count(*)::text FROM user_favorites WHERE user_id=$1 AND `+tc.column+`=$2`, tc.actor, id))
				require.Equal(t, mode.count, a.persistedID(t, `SELECT count(*)::text FROM product_audit_events f
				   JOIN user_favorites r ON r.id=f.target_sequence_id AND r.user_id=f.target_owner_id
				   WHERE f.operation='favorite.set' AND f.outcome='committed' AND f.related_type=$3
				   AND f.target_id=$2 AND f.actor_id=$1 AND f.target_owner_id=$1
				   AND r.`+tc.column+`=$2`, tc.actor, id, tc.kind))
				if mode.suffix == "true" && tc.kind != "user" {
					attempt := a.root(t, tc.kind, tc.actor, "org_admin", id)
					a.witness(t, "favorite.set", tc.actor, productWitness{id: id, owner: tc.actor, org: a.org, attempt: attempt})
				}
				if mode.suffix == "true" && tc.kind == "user" {
					created := a.witness(t, "user.create", tc.actor, productWitness{id: id, owner: id})
					a.witness(t, "favorite.set", tc.actor, productWitness{id: id, owner: tc.actor, attempt: created.attempt})
				}
			}
		})
	}
	a.exec(t, `CREATE FUNCTION reject_create_favorite_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF NEW.operation='favorite.set' AND NEW.outcome='committed' THEN
			RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='favorite audit fixture';
		END IF;
		RETURN NEW;
	END $$;
	CREATE TRIGGER reject_create_favorite_audit BEFORE INSERT ON product_audit_events
	FOR EACH ROW EXECUTE FUNCTION reject_create_favorite_audit()`)
	count := func() string {
		return a.persistedID(t, `SELECT concat_ws(':',
		  (SELECT count(*) FROM schedules), (SELECT count(*) FROM user_favorites),
		  (SELECT count(*) FROM global_root_create_audit_events WHERE outcome='committed'),
		  (SELECT count(*) FROM product_audit_events WHERE outcome='committed'))`)
	}
	before := count()
	expect := a.ExpectBackendError("GraphQL operation failed")
	rejected := a.GraphQLQueryUserT(t, a.oa, `mutation{createSchedule(input:{name:"favorite-write-rollback",timeZone:"UTC",favorite:true}){id}}`)
	expect()
	require.NotEmpty(t, rejected.Errors)
	require.Equal(t, before, count(), "root, relationship and success witnesses roll back")
}
