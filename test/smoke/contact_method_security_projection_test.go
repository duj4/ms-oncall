package smoke

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/graphql2"
)

func TestContactMethodSecurityProjection(t *testing.T) {
	f := newPersonalFixture(t)
	h := f.h
	healthQuery := func(id string) string {
		return fmt.Sprintf(`{userNotificationHealth(userID:%q){
			applicable hasNotificationRules hasConfiguredRoute
			contactMethods{type pending disabled verification provider hasRule}}}`, h.UUID(id))
	}
	summary := func(r personalResult) graphql2.UserNotificationHealth {
		t.Helper()
		r.requireOK(t, "userNotificationHealth")
		var result graphql2.UserNotificationHealth
		require.NoError(t, json.Unmarshal(r.data["userNotificationHealth"], &result))
		return result
	}

	empty := summary(f.human(t, "oa", healthQuery("oa")))
	require.True(t, empty.Applicable)
	require.Empty(t, empty.ContactMethods)
	require.False(t, empty.HasNotificationRules)
	require.False(t, empty.HasConfiguredRoute)
	for _, use := range []struct{ actor, target string }{{"oa", "b"}, {"om", "om"}, {"od", "om"}} {
		f.human(t, use.actor, healthQuery(use.target)).requireDenied(t)
	}
	for _, use := range []struct{ actor, target string }{{"paa", "om"}, {"paa", "b"}, {"pd0", "b"}} {
		require.True(t, summary(f.human(t, use.actor, healthQuery(use.target))).Applicable)
	}
	defaultUser := summary(f.human(t, "pd0", healthQuery("od")))
	require.False(t, defaultUser.Applicable)
	require.Empty(t, defaultUser.ContactMethods)
	require.False(t, defaultUser.HasNotificationRules)

	const raw = "https://example.invalid/v1/goalert/contact-method/synthetic-gateway-opaque"
	id := h.UUID("projection-webhook")
	s2Exec(t, f.s2Fixture, `INSERT INTO user_contact_methods(id,user_id,name,type,value,private,disabled,pending)
		VALUES ($1,$2,'Synthetic webhook','WEBHOOK',$3,true,false,true)`, id, h.UUID("oa"), raw)
	pending := summary(f.human(t, "oa", healthQuery("oa")))
	require.Len(t, pending.ContactMethods, 1)
	require.True(t, pending.ContactMethods[0].Pending)
	require.Equal(t, graphql2.ContactMethodVerificationHealthPending, pending.ContactMethods[0].Verification)
	require.False(t, pending.HasNotificationRules)

	s2Exec(t, f.s2Fixture, "INSERT INTO user_notification_rules(user_id,contact_method_id,delay_minutes) VALUES($1,$2,7)", h.UUID("oa"), id)
	s2Exec(t, f.s2Fixture, "UPDATE user_contact_methods SET disabled=true,pending=false WHERE id=$1", id)
	disabled := summary(f.human(t, "paa", healthQuery("oa")))
	require.True(t, disabled.ContactMethods[0].Disabled)
	require.True(t, disabled.ContactMethods[0].HasRule)
	require.True(t, disabled.HasNotificationRules)
	require.False(t, disabled.HasConfiguredRoute)
	s2Exec(t, f.s2Fixture, "UPDATE user_contact_methods SET disabled=false WHERE id=$1", id)
	configured := summary(f.human(t, "pd0", healthQuery("oa")))
	require.False(t, configured.ContactMethods[0].Pending)
	require.True(t, configured.HasConfiguredRoute)
	require.NotContains(t, fmt.Sprint(configured), "synthetic-gateway-opaque")

	ownerKey := f.issue(t, "oa", nil)
	peerKey := f.issue(t, "om", nil)
	paKey := f.issue(t, "pd0", nil)
	require.Equal(t, configured, summary(f.gql(t, ownerKey.Token, healthQuery("oa"))))
	require.Equal(t, configured, summary(f.gql(t, paKey.Token, healthQuery("oa"))))
	f.gql(t, ownerKey.Token, healthQuery("b")).requireDenied(t)
	f.gql(t, peerKey.Token, healthQuery("oa")).requireDenied(t)

	view := fmt.Sprintf(`{own:userContactMethod(id:%q){...Privacy}
		user(id:%q){contactMethods{...Privacy} notificationRules{id delayMinutes contactMethod{...Privacy}}}}
		fragment Privacy on UserContactMethod {private value formattedValue dest{args values{fieldID value}displayInfo{... on DestinationDisplayInfo{text linkURL}}}}`, id, h.UUID("oa"))
	owner := f.gql(t, ownerKey.Token, view)
	owner.requireOK(t, "own")
	require.Contains(t, string(owner.raw), raw)
	peer := f.gql(t, peerKey.Token, view)
	peer.requireOK(t, "own")
	require.Contains(t, string(peer.raw), `"delayMinutes":7`)
	require.Contains(t, string(peer.raw), `"private":true`)
	require.NotContains(t, string(peer.raw), "synthetic-gateway-opaque")
	require.NotContains(t, string(peer.raw), "example.invalid")

	update := fmt.Sprintf(`mutation{updateUserContactMethod(input:{id:%q,name:"Rejected label",private:false})}`, id)
	f.gql(t, ownerKey.Token, update).requireDenied(t)
	f.human(t, "paa", update).requireDenied(t)
	require.Equal(t, "true", s2Scalar(t, f.s2Fixture, `SELECT (private AND name='Synthetic webhook')::text FROM user_contact_methods WHERE id=$1`, id))
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
		WHERE operation='contact_method.update' AND target_id=$1 AND outcome='committed'`, id))

	s2Exec(t, f.s2Fixture, "UPDATE users SET role='user' WHERE id=$1", h.UUID("pd0"))
	f.human(t, "pd0", healthQuery("oa")).requireDenied(t)
	require.GreaterOrEqual(t, f.gql(t, paKey.Token, healthQuery("oa")).status, 400)
}
