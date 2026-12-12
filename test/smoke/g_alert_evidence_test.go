package smoke

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/test/smoke/harness"
)

const evidenceSentinel = "unprojected-status-detail-sentinel"

type gAlertEvidenceFixture struct {
	Bundle, Single             string
	Retained, Removed, Foreign int
}

func setupGAlertEvidence(t *testing.T, f personalFixture) gAlertEvidenceFixture {
	t.Helper()
	h := f.h
	// These GraphQL and browser cases exercise Alert operations and diagnostics.
	// Their ordinary application writes do not require extra SMTP deliveries
	// from the shared organization fixture.
	s2Exec(t, f.s2Fixture, `DELETE FROM user_notification_rules`)
	fixture := gAlertEvidenceFixture{Bundle: h.UUID("evidence-bundle"), Single: h.UUID("evidence-single")}
	createClosed := func(service, summary string) int {
		t.Helper()
		var id int
		require.NoError(t, h.App().DB().QueryRow(`
			INSERT INTO alerts(service_id,summary,status)
			VALUES ($1,$2,'closed') RETURNING id`, service, summary).Scan(&id))
		return id
	}
	s2Exec(t, f.s2Fixture, `
		INSERT INTO services (id, name, organization_id, escalation_policy_id)
		SELECT $1, 'Other evidence service', organization_id, escalation_policy_id
		FROM services WHERE id = $2`, h.UUID("evidence-other-service"), h.UUID("svc-a"))
	fixture.Removed = createClosed(h.UUID("evidence-other-service"), "Removed closed alert")
	fixture.Retained = createClosed(h.UUID("svc-a"), "Closed feedback scenario")
	// Seed one historical close timestamp. The production close trigger
	// deliberately prevents changing it after a real transition.
	tx, err := h.App().DB().BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(t.Context(), `ALTER TABLE alerts DISABLE TRIGGER record_alert_closed_at`)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), `UPDATE alerts SET closed_at = now() - interval '2 days' WHERE id = $1`, fixture.Removed)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), `ALTER TABLE alerts ENABLE TRIGGER record_alert_closed_at`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	fixture.Foreign = h.CreateAlert(h.UUID("svc-b"), "Foreign G-ALERT browser alert").ID()
	s2Exec(t, f.s2Fixture, `INSERT INTO alert_feedback(alert_id,noise_reason) VALUES ($1,'False positive')`, fixture.Retained)
	s2Exec(t, f.s2Fixture, `INSERT INTO user_contact_methods(id,user_id,name,type,value,pending)
		VALUES ($1,$2,'Evidence phone','SMS',$3,false)`, h.UUID("evidence-cm"), h.UUID("om"), h.Phone("1"))
	for _, evidence := range []struct {
		id, queueType string
		bundle        bool
		members       []int
	}{
		{fixture.Bundle, "alert_notification_bundle", true, []int{fixture.Removed, fixture.Retained}},
		{fixture.Single, "alert_notification", false, []int{fixture.Retained}},
	} {
		s2Exec(t, f.s2Fixture, `
			INSERT INTO logical_alert_notifications(id,organization_id,user_id,contact_method_id,membership_response_version,
				contact_response_version,provider,reply_nonce,original_member_count,is_bundle,first_accepted_at)
			SELECT $1,$2,cm.user_id,cm.id,u.membership_response_version,cm.contact_response_version,
				'twilio-sms','0000000000',$4,$5,now()
			FROM user_contact_methods cm JOIN users u ON u.id = cm.user_id WHERE cm.id = $3`,
			evidence.id, h.UUID("s2-org-a"), h.UUID("evidence-cm"), len(evidence.members), evidence.bundle)
		if evidence.bundle {
			s2Exec(t, f.s2Fixture, `
				INSERT INTO outgoing_messages(id,message_type,response_bundle_organization_id,user_id,contact_method_id,last_status,sent_at)
				VALUES ($1,$2,$3,$4,$5,'sent',now())`, evidence.id, evidence.queueType, h.UUID("s2-org-a"), h.UUID("om"), h.UUID("evidence-cm"))
		} else {
			s2Exec(t, f.s2Fixture, `
				INSERT INTO outgoing_messages(id,message_type,service_id,alert_id,escalation_policy_id,user_id,contact_method_id,last_status,sent_at)
				SELECT $1,$2,s.id,$3,s.escalation_policy_id,$4,$5,'sent',now() FROM services s WHERE s.id=$6`,
				evidence.id, evidence.queueType, fixture.Retained, h.UUID("om"), h.UUID("evidence-cm"), h.UUID("svc-a"))
		}
		s2Exec(t, f.s2Fixture, `UPDATE outgoing_messages SET last_status='delivered', last_status_at=now(), status_details=$2, src_value=$2 WHERE id=$1`,
			evidence.id, evidenceSentinel)
		s2Exec(t, f.s2Fixture, `INSERT INTO message_status_history(message_id,status,status_details,timestamp)
			VALUES ($1,'sending',$2,now()-interval '1 second')`, evidence.id, evidenceSentinel)
		attempt := h.UUID("attempt-" + evidence.id)
		s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_delivery_attempts(id, notification_id, provider_account_digest, recipient_digest, status)
			VALUES ($1,$2,decode(repeat('AA',32),'hex'),decode(repeat('BB',32),'hex'),'accepted')`, attempt, evidence.id)
		for _, member := range evidence.members {
			s2Exec(t, f.s2Fixture, `INSERT INTO logical_alert_notification_members(notification_id,alert_id,service_id,stage_entry_id)
				SELECT $1,id,service_id,gen_random_uuid() FROM alerts WHERE id=$2`, evidence.id, member)
			s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_response_results(notification_id,alert_id,action,attempt_id,outcome)
				VALUES ($1,$2,'close',$3,'applied')`, evidence.id, member, attempt)
		}
	}
	return fixture
}

func TestGAlertNotificationEvidenceAuthority(t *testing.T) {
	f := newPersonalFixture(t)
	defer f.h.Close()
	fixture := setupGAlertEvidence(t, f)
	bundleQuery := fmt.Sprintf(`{alertNotificationEvidence(messageID:%q){
		originalMemberCount members{alertID serviceID} deliveryAttempts{id state} responses{alertID outcome} statusHistory{status timestamp}
	}}`, fixture.Bundle)
	for _, actor := range []string{"oa", "om", "od"} {
		f.human(t, actor, bundleQuery).requireDenied(t)
	}
	for _, actor := range []string{"om", "paa", "pd0"} {
		key := f.issue(t, actor, nil)
		f.gql(t, key.Token, bundleQuery).requireDenied(t)
	}

	f.human(t, "paa", bundleQuery).requireOK(t, "alertNotificationEvidence")
	cfg := f.h.Config()
	cfg.Maintenance.AlertCleanupDays = 1
	f.h.RestartGoAlertWithConfig(cfg)
	require.Eventually(t, func() bool {
		return s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM alerts WHERE id = $1`, fixture.Removed) == "0"
	}, 15*time.Second, 100*time.Millisecond)
	for _, actor := range []string{"paa", "pd0"} {
		for _, id := range []string{fixture.Bundle, fixture.Single} {
			result := f.human(t, actor, fmt.Sprintf(`{
				alertNotificationEvidence(messageID:%q){originalMemberCount members{alertID serviceID} responses{alertID outcome}
					deliveryAttempts{id state} statusHistory{status timestamp}}
				messageLogs{nodes{id source providerID}}
			}`, id))
			result.requireOK(t, "alertNotificationEvidence")
			raw := string(result.data["alertNotificationEvidence"])
			require.Contains(t, raw, `"status":"delivered"`)
			require.Contains(t, raw, `"status":"sending"`)
			require.Less(t, bytes.Index([]byte(raw), []byte(`"status":"delivered"`)), bytes.Index([]byte(raw), []byte(`"status":"sending"`)))
			require.Contains(t, raw, `"state":"accepted"`)
			require.Contains(t, raw, fmt.Sprintf(`"alertID":%d,`, fixture.Retained))
			require.NotContains(t, raw, fmt.Sprintf(`"alertID":%d,`, fixture.Removed))
			require.NotContains(t, string(result.raw), evidenceSentinel)
			if id == fixture.Bundle {
				require.Contains(t, raw, `"originalMemberCount":2`)
			} else {
				require.Contains(t, raw, `"originalMemberCount":1`)
			}
		}
	}
}

func TestGAlertBusinessBrowser(t *testing.T) {
	harness.RequireDatabase(t)
	require.NotEmpty(t, os.Getenv("G_ALERT_CHROMIUM"))
	f := newPersonalFixture(t)
	defer f.h.Close()
	fixture := setupGAlertEvidence(t, f)
	cfg := f.h.Config()
	cfg.Maintenance.AlertCleanupDays = 1
	f.h.RestartGoAlertWithConfig(cfg)
	require.Eventually(t, func() bool {
		return s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM alerts WHERE id = $1`, fixture.Removed) == "0"
	}, 15*time.Second, 100*time.Millisecond)
	input, err := json.Marshal(map[string]any{
		"url": f.h.URL(), "cookieName": auth.CookieName, "actors": f.tokens,
		"homeService": f.h.UUID("svc-a"), "homeOrg": f.h.UUID("s2-org-a"),
		"foreignOrg": f.h.UUID("s2-org-b"),
		"homePolicy": s2Scalar(t, f.s2Fixture, "SELECT escalation_policy_id::text FROM services WHERE id=$1", f.h.UUID("svc-a")),
		"logStart":   f.h.Now().Add(-time.Hour).Format(time.RFC3339),
		"logEnd":     f.h.Now().Add(time.Hour).Format(time.RFC3339),
		"evidence":   fixture,
	})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), "node", "testdata/g-alert-browser.ts")
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
}
