package smoke

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/log"
	"golang.org/x/sync/errgroup"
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
		VALUES ($1,$3,'Bundle phone','SMS',$4,false), ($2,$3,'Single phone','SMS',$5,false)`,
		h.UUID("evidence-cm"), h.UUID("evidence-single-cm"), h.UUID("om"), h.Phone("1"), h.Phone("2"))
	for _, evidence := range []struct {
		id, queueType, cm string
		bundle            bool
		members           []int
	}{
		{fixture.Bundle, "alert_notification_bundle", h.UUID("evidence-cm"), true, []int{fixture.Removed, fixture.Retained}},
		{fixture.Single, "alert_notification", h.UUID("evidence-single-cm"), false, []int{fixture.Retained}},
	} {
		s2Exec(t, f.s2Fixture, `
			INSERT INTO logical_alert_notifications(id,organization_id,user_id,contact_method_id,membership_response_version,
				contact_response_version,provider,reply_nonce,original_member_count,is_bundle,first_accepted_at)
			SELECT $1,$2,cm.user_id,cm.id,u.membership_response_version,cm.contact_response_version,
				'twilio-sms','0000000000',$4,$5,now()
			FROM user_contact_methods cm JOIN users u ON u.id = cm.user_id WHERE cm.id = $3`,
			evidence.id, h.UUID("s2-org-a"), evidence.cm, len(evidence.members), evidence.bundle)
		if evidence.bundle {
			s2Exec(t, f.s2Fixture, `
				INSERT INTO outgoing_messages(id,message_type,response_bundle_organization_id,user_id,contact_method_id,last_status,sent_at)
				VALUES ($1,$2,$3,$4,$5,'sent',now())`, evidence.id, evidence.queueType, h.UUID("s2-org-a"), h.UUID("om"), evidence.cm)
		} else {
			s2Exec(t, f.s2Fixture, `
				INSERT INTO outgoing_messages(id,message_type,service_id,alert_id,escalation_policy_id,user_id,contact_method_id,last_status,sent_at)
				SELECT $1,$2,s.id,$3,s.escalation_policy_id,$4,$5,'sent',now() FROM services s WHERE s.id=$6`,
				evidence.id, evidence.queueType, fixture.Retained, h.UUID("om"), evidence.cm, h.UUID("svc-a"))
		}
		s2Exec(t, f.s2Fixture, `UPDATE outgoing_messages SET last_status='delivered', last_status_at=now(), status_details=$2, src_value=$2 WHERE id=$1`,
			evidence.id, evidenceSentinel)
		s2Exec(t, f.s2Fixture, `INSERT INTO message_status_history(message_id,status,status_details,timestamp)
			VALUES ($1,'sending',$2,now()-interval '1 second')`, evidence.id, evidenceSentinel)
		attempt := h.UUID("attempt-" + evidence.id)
		s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_delivery_attempts(id, notification_id, provider_account_digest, recipient_digest, status)
			VALUES ($1,$2,decode(repeat('AA',32),'hex'),decode(repeat('BB',32),'hex'),'accepted')`, attempt, evidence.id)
		s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_delivery_status_events(attempt_id,status)
			VALUES ($1,'delivered')`, attempt)
		for _, member := range evidence.members {
			s2Exec(t, f.s2Fixture, `INSERT INTO logical_alert_notification_members(notification_id,alert_id,service_id,stage_entry_id)
				SELECT $1,id,service_id,gen_random_uuid() FROM alerts WHERE id=$2`, evidence.id, member)
			s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_response_results(notification_id,alert_id,action,attempt_id,outcome)
				VALUES ($1,$2,'close',$3,'applied')`, evidence.id, member, attempt)
		}
	}
	return fixture
}

func deleteGAlertContactMethod(t *testing.T, f personalFixture, owner, id string) {
	t.Helper()
	actor := f.h.UUID(owner)
	request := nativeConfirmedQuery(t, f.h, actor, "CONTACT_METHOD", []string{id}, nativeDelete("contactMethod", id))
	result := f.h.GraphQLQueryUserT(t, actor, request)
	require.Empty(t, result.Errors)
	require.JSONEq(t, `{"deleteAll":true}`, string(result.Data))
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM user_contact_methods WHERE id=$1`, id))
}

func TestGAlertNotificationStatusLifecycle(t *testing.T) {
	f := newPersonalFixture(t)
	h := f.h
	cm, destination := h.UUID("real-evidence-phone"), h.Phone("1")
	h.SetConfigValue("General.DisableMessageBundles", "false")
	s2Exec(t, f.s2Fixture, `DELETE FROM user_notification_rules`)
	s2Exec(t, f.s2Fixture, `UPDATE escalation_policies SET repeat=0 WHERE id=$1`, h.UUID("ep-a"))
	s2Exec(t, f.s2Fixture, `UPDATE escalation_policy_steps SET delay=60 WHERE escalation_policy_id=$1`, h.UUID("ep-a"))
	// An older pending timestamp puts queue creation and attempt admission in
	// different statistic buckets without making notification setup synthetic.
	s2Exec(t, f.s2Fixture, `CREATE FUNCTION evidence_outbox_clock() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN NEW.created_at=NEW.created_at-interval '3 minutes'; RETURN NEW; END $$;
		CREATE TRIGGER evidence_outbox_clock BEFORE INSERT ON outgoing_messages
		FOR EACH ROW WHEN (NEW.message_type='alert_notification') EXECUTE FUNCTION evidence_outbox_clock()`)
	s2Exec(t, f.s2Fixture, `INSERT INTO user_contact_methods(id,user_id,name,type,value,pending,enable_status_updates)
		VALUES ($1,$2,'Lifecycle phone','SMS',$3,false,false)`, cm, h.UUID("aowner"), destination)
	h.AddNotificationRule(h.UUID("aowner"), cm, 0)

	type deliveredNotification struct {
		id      uuid.UUID
		attempt uuid.UUID
	}
	phone := h.Twilio(t).Device(destination)
	single := h.CreateAlert(h.UUID("svc-a"), "Lifecycle Single")
	require.NoError(t, h.App().Engine.Resume(t.Context()))
	singleSMS := phone.ExpectSMS("Lifecycle Single", "to ack")
	waitForDelivery := func(member int) deliveredNotification {
		t.Helper()
		var found deliveredNotification
		require.Eventually(t, func() bool {
			err := h.App().DB().QueryRow(`
				SELECT n.id, d.id FROM logical_alert_notifications n
				JOIN logical_alert_notification_members m ON m.notification_id=n.id
				JOIN alert_notification_delivery_attempts d ON d.notification_id=n.id
				JOIN alert_notification_delivery_status_events e ON e.attempt_id=d.id
				WHERE m.alert_id=$1 AND e.status='delivered'`, member).Scan(&found.id, &found.attempt)
			return err == nil
		}, 5*time.Second, 25*time.Millisecond)
		return found
	}
	singleDelivery := waitForDelivery(single.ID())
	pauseStepOrganizationEngine(t, h)
	first := h.CreateAlert(h.UUID("svc-a"), "Lifecycle Bundle First")
	last := h.CreateAlert(h.UUID("svc-a"), "Lifecycle Bundle Last")
	require.NoError(t, h.App().Engine.Resume(t.Context()))
	bundleSMS := phone.ExpectSMS("2 unacked", "to close these alerts")
	bundleDelivery := waitForDelivery(first.ID())
	require.Equal(t, bundleDelivery, waitForDelivery(last.ID()))
	require.NotEqual(t, singleDelivery.id, bundleDelivery.id)

	// Replay a late failed callback and duplicate delivered callbacks for the
	// real single attempt. Each first-observed timestamp is retained once.
	receipt := notification.DeliveryReceipt{
		Provider: twilio.DestTypeTwilioSMS, Account: h.Config().Twilio.AccountSID,
		Recipient: destination, Route: singleSMS.From(), ExternalID: singleSMS.(interface{ ID() string }).ID(),
		AttemptID: singleDelivery.attempt,
	}
	observe := func(status string) string {
		t.Helper()
		return s2Scalar(t, f.s2Fixture, `SELECT observed_at::text FROM alert_notification_delivery_status_events
			WHERE attempt_id=$1 AND status=$2`, singleDelivery.attempt, status)
	}
	deliveredAt := observe("delivered")
	group, ctx := errgroup.WithContext(h.Config().Context(t.Context()))
	for _, state := range []notification.State{notification.StateFailedPerm, notification.StateDelivered, notification.StateDelivered} {
		group.Go(func() error {
			callback := receipt
			callback.State = state
			return h.App().Engine.ConfirmDelivery(ctx, callback)
		})
	}
	require.NoError(t, group.Wait())
	require.Equal(t, deliveredAt, observe("delivered"))
	require.NotEmpty(t, observe("failed"))
	s2Exec(t, f.s2Fixture, `CREATE FUNCTION reject_delivery_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'synthetic delivery evidence rollback'; END $$;
		CREATE TRIGGER reject_delivery_evidence BEFORE INSERT ON alert_notification_delivery_status_events
		FOR EACH ROW WHEN (NEW.status='read') EXECUTE FUNCTION reject_delivery_evidence()`)
	failedReceipt := receipt
	failedReceipt.State = notification.StateRead
	require.ErrorContains(t, h.App().Engine.ConfirmDelivery(h.Config().Context(t.Context()), failedReceipt), "synthetic delivery evidence rollback")
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM alert_notification_delivery_status_events
		WHERE attempt_id=$1 AND status='read'`, singleDelivery.attempt))
	s2Exec(t, f.s2Fixture, `DROP TRIGGER reject_delivery_evidence ON alert_notification_delivery_status_events`)

	bundleSMS.ThenReply(notificationReply(t, bundleSMS, 2)).ThenExpect("Response applied to 2 of 2 notified alerts.")
	singleSMS.ThenReply(notificationReply(t, singleSMS, 2)).ThenExpect("Response applied to 1 of 1 notified alerts.")
	for _, id := range []int{single.ID(), first.ID(), last.ID()} {
		multiAckStatus(t, h, id, "closed")
	}
	// Install an admitted-but-unconfirmed attempt, the crash boundary
	// between creating an attempt and receiving a credible Provider result.
	pauseStepOrganizationEngine(t, h)
	unknown, unknownAttempt := h.UUID("unconfirmed-logical"), h.UUID("unconfirmed-attempt")
	s2Exec(t, f.s2Fixture, `INSERT INTO logical_alert_notifications(id, organization_id,user_id,contact_method_id,
		membership_response_version,contact_response_version,provider,reply_nonce,is_bundle,original_member_count)
		SELECT $1,organization_id,user_id,contact_method_id,membership_response_version,contact_response_version,
		    provider,'0000000000',false,1 FROM logical_alert_notifications WHERE id=$2`, unknown, singleDelivery.id)
	s2Exec(t, f.s2Fixture, `INSERT INTO logical_alert_notification_members(notification_id,alert_id,service_id,stage_entry_id)
		SELECT $1,alert_id,service_id,stage_entry_id FROM logical_alert_notification_members WHERE notification_id=$2`, unknown, singleDelivery.id)
	s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_delivery_attempts(id,notification_id,provider_account_digest,recipient_digest)
		SELECT $1,$2,provider_account_digest,recipient_digest FROM alert_notification_delivery_attempts WHERE id=$3`, unknownAttempt, unknown, singleDelivery.attempt)

	readLogs := func(actor string) map[string]string {
		t.Helper()
		result := f.human(t, actor, `{messageLogs(input:{search:"sms"}){nodes{id status source providerID hasAlertNotificationEvidence}}}`)
		result.requireOK(t, "messageLogs")
		var data struct {
			Nodes []struct {
				ID, Status                   string
				Source, ProviderID           *string
				HasAlertNotificationEvidence bool
			}
		}
		require.NoError(t, json.Unmarshal(result.data["messageLogs"], &data))
		states := map[string]string{}
		for _, node := range data.Nodes {
			require.True(t, node.HasAlertNotificationEvidence)
			require.Nil(t, node.Source)
			require.Nil(t, node.ProviderID)
			require.NotContains(t, states, node.ID)
			states[node.ID] = node.Status
		}
		return states
	}
	checkHistory := func(actor string, delivery deliveredNotification, count, activeMembers int) []graphql2.AlertNotificationStatusEvent {
		t.Helper()
		result := f.human(t, actor, fmt.Sprintf(`{alertNotificationEvidence(messageID:%q){
			originalMemberCount members{alertID serviceID} deliveryAttempts{id state} responses{alertID outcome}
			statusHistory{status timestamp}}}`, delivery.id.String()))
		result.requireOK(t, "alertNotificationEvidence")
		require.NotContains(t, string(result.raw), evidenceSentinel)
		require.NotContains(t, string(result.raw), "responseVersion")
		require.NotContains(t, string(result.raw), receipt.ExternalID)
		var evidence graphql2.AlertNotificationEvidence
		require.NoError(t, json.Unmarshal(result.data["alertNotificationEvidence"], &evidence))
		require.Equal(t, count, evidence.OriginalMemberCount)
		require.Len(t, evidence.Members, activeMembers)
		require.Len(t, evidence.Responses, activeMembers)
		require.Len(t, evidence.DeliveryAttempts, 1)
		require.Equal(t, delivery.attempt.String(), evidence.DeliveryAttempts[0].ID)
		var statuses []string
		for _, event := range evidence.StatusHistory {
			require.False(t, event.Timestamp.IsZero())
			statuses = append(statuses, event.Status)
		}
		require.Contains(t, statuses, "delivered")
		require.Contains(t, statuses, "sending")
		require.Contains(t, statuses, "failed")
		return evidence.StatusHistory
	}
	logicalIDs := []string{singleDelivery.id.String(), bundleDelivery.id.String()}
	for _, id := range logicalIDs {
		require.Equal(t, "1", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM outgoing_messages WHERE id=$1`, id))
		require.NotEqual(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM message_status_history WHERE message_id=$1`, id))
	}
	before := checkHistory("paa", singleDelivery, 1, 1)
	require.Equal(t, map[string]string{logicalIDs[0]: "Delivered", logicalIDs[1]: "Delivered", unknown: "Unknown"}, readLogs("paa"))
	var earliest, latest time.Time
	require.NoError(t, h.App().DB().QueryRow(`SELECT min(created_at), max(created_at) FROM outgoing_messages
		WHERE id IN ($1,$2)`, singleDelivery.id, bundleDelivery.id).Scan(&earliest, &latest))
	origin := earliest.Truncate(time.Minute)
	cutoff := latest.Truncate(time.Minute).Add(time.Minute)
	windowQuery := func(after string) string {
		return fmt.Sprintf(`{messageLogs(input:{search:"S2 SYNTHETIC aowner",createdAfter:%q,createdBefore:%q,omit:[%q],first:1,after:%q}){
		nodes{id createdAt userName} pageInfo{hasNextPage endCursor}
		stats{timeSeries(input:{bucketDuration:"PT1M",bucketOrigin:%q}){start end count}}
	}}`, origin.Format(time.RFC3339), cutoff.Format(time.RFC3339), unknown, after, origin.Format(time.RFC3339))
	}
	windowBefore := f.human(t, "paa", windowQuery(""))
	windowBefore.requireOK(t, "messageLogs")
	var window struct {
		Nodes    []graphql2.DebugMessage
		PageInfo graphql2.PageInfo
		Stats    struct{ TimeSeries []graphql2.TimeSeriesBucket }
	}
	require.NoError(t, json.Unmarshal(windowBefore.data["messageLogs"], &window))
	require.Len(t, window.Nodes, 1)
	require.True(t, window.PageInfo.HasNextPage)
	require.NotNil(t, window.PageInfo.EndCursor)
	require.NotEmpty(t, *window.PageInfo.EndCursor)
	var bucketCount int
	for _, bucket := range window.Stats.TimeSeries {
		bucketCount += bucket.Count
	}
	require.Equal(t, 2, bucketCount)
	require.NotNil(t, window.Nodes[0].UserName)
	require.Equal(t, "S2 SYNTHETIC aowner", *window.Nodes[0].UserName)
	continuation := windowQuery(*window.PageInfo.EndCursor)
	pageTwoBefore := f.human(t, "paa", continuation)
	pageTwoBefore.requireOK(t, "messageLogs")
	var pageTwo graphql2.MessageLogConnection
	require.NoError(t, json.Unmarshal(pageTwoBefore.data["messageLogs"], &pageTwo))
	require.Len(t, pageTwo.Nodes, 1)
	require.ElementsMatch(t, logicalIDs, []string{window.Nodes[0].ID, pageTwo.Nodes[0].ID})
	require.False(t, pageTwo.PageInfo.HasNextPage)
	// D09 still rejects deleting a contact method with live bundle links.
	// Retire the closed members' queue records on the private database first
	// and then use the supported contact method mutation for the single.
	_, rejected := nativePreview(t, h, h.UUID("aowner"), "CONTACT_METHOD", []string{cm}, 100, "")
	require.NotEmpty(t, rejected.Errors)
	require.Equal(t, "DELETION_UNAVAILABLE", rejected.Errors[0].Extensions.Code)
	// Pause a genuine receipt for the bundle after it has taken the recipient
	// locks. Retire its closed outbox records while the receipt is still active.
	raceCtx, cancelRace := context.WithTimeout(h.Config().Context(t.Context()), 10*time.Second)
	defer cancelRace()
	db := h.App().DB()
	blocking, err := db.BeginTx(raceCtx, nil)
	require.NoError(t, err)
	var confirm errgroup.Group
	defer func() {
		_ = blocking.Rollback()
		_ = confirm.Wait()
	}()
	var blockerPID int
	require.NoError(t, blocking.QueryRowContext(raceCtx, `SELECT pg_backend_pid()`).Scan(&blockerPID))
	_, err = blocking.ExecContext(raceCtx, `SELECT id FROM alert_notification_delivery_attempts WHERE id=$1 FOR UPDATE`, bundleDelivery.attempt)
	require.NoError(t, err)
	const failedBundleReceipts = `SELECT count(*)::text FROM alert_notification_delivery_status_events WHERE attempt_id=$1 AND status='failed'`
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, failedBundleReceipts, bundleDelivery.attempt))
	receipt.State = notification.StateFailedPerm
	receipt.AttemptID = bundleDelivery.attempt
	receipt.Route = bundleSMS.From()
	receipt.ExternalID = bundleSMS.(interface{ ID() string }).ID()
	confirm.Go(func() error { return h.App().Engine.ConfirmDelivery(raceCtx, receipt) })
	require.Eventually(t, func() bool {
		var waiting bool
		err := db.QueryRowContext(raceCtx, `SELECT EXISTS (SELECT FROM pg_stat_activity
			WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
			  AND query LIKE '%SELECT provider_message_digest, route_digest%')`, blockerPID).Scan(&waiting)
		return err == nil && waiting
	}, 4*time.Second, 20*time.Millisecond)
	_, err = db.ExecContext(raceCtx, `DELETE FROM outgoing_messages WHERE contact_method_id=$1
		AND (id=$2 OR (last_status='bundled' AND status_details=$2::text))`, cm, bundleDelivery.id)
	require.NoError(t, err)
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM message_status_history WHERE message_id=$1`, bundleDelivery.id))
	require.NoError(t, blocking.Commit())
	require.NoError(t, confirm.Wait())
	require.Equal(t, "1", s2Scalar(t, f.s2Fixture, failedBundleReceipts, bundleDelivery.attempt))
	deleteGAlertContactMethod(t, f, "aowner", cm)
	for _, id := range logicalIDs {
		require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM outgoing_messages WHERE id=$1`, id))
		require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM message_status_history WHERE message_id=$1`, id))
	}
	for _, actor := range []string{"paa", "pd0"} {
		require.Equal(t, map[string]string{logicalIDs[0]: "Delivered", logicalIDs[1]: "Delivered", unknown: "Unknown"}, readLogs(actor))
		require.Equal(t, before, checkHistory(actor, singleDelivery, 1, 1))
		checkHistory(actor, bundleDelivery, 2, 2)
		after := f.human(t, actor, windowQuery(""))
		after.requireOK(t, "messageLogs")
		require.JSONEq(t, string(windowBefore.data["messageLogs"]), string(after.data["messageLogs"]))
		pageTwoAfter := f.human(t, actor, continuation)
		pageTwoAfter.requireOK(t, "messageLogs")
		require.JSONEq(t, string(pageTwoBefore.data["messageLogs"]), string(pageTwoAfter.data["messageLogs"]))
	}
	diagnostics := fmt.Sprintf(`{messageLogs{nodes{id}} alertNotificationEvidence(messageID:%q){statusHistory{status}}}`, logicalIDs[0])
	for _, actor := range []string{"oa", "om", "od"} {
		f.human(t, actor, diagnostics).requireDenied(t)
	}
	key := f.issue(t, "pd0", nil)
	f.gql(t, key.Token, diagnostics).requireDenied(t)

	// Retention removes only closed members, then removes their shared proof
	// after the final Alert. Audit has its own lifetime.
	s2Exec(t, f.s2Fixture, `DELETE FROM alerts WHERE id=$1 AND status='closed'`, first.ID())
	checkHistory("pd0", bundleDelivery, 2, 1)
	s2Exec(t, f.s2Fixture, `DELETE FROM alerts WHERE id=$1 AND status='closed'`, last.ID())
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM logical_alert_notifications WHERE id=$1`, bundleDelivery.id))
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM alert_notification_delivery_status_events WHERE attempt_id=$1`, bundleDelivery.attempt))
	require.Equal(t, "2", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM product_audit_events
		WHERE operation='notification_response.apply' AND target_sequence_id IN ($1,$2) AND outcome='committed'`, first.ID(), last.ID()))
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
	s2Exec(t, f.s2Fixture, `INSERT INTO alerts(service_id, summary, status)
		SELECT $1, 'Foreign alert pagination ' || idx, 'closed' FROM generate_series(1,32) idx`, f.h.UUID("svc-b"))
	fixture := setupGAlertEvidence(t, f)
	for _, state := range []string{"unknown", "failed"} {
		id, attempt := f.h.UUID("browser-"+state), f.h.UUID("browser-attempt-"+state)
		s2Exec(t, f.s2Fixture, `INSERT INTO logical_alert_notifications(id,organization_id,user_id,contact_method_id,
			membership_response_version,contact_response_version,provider,reply_nonce,original_member_count,is_bundle)
			SELECT $1,organization_id,user_id,contact_method_id,membership_response_version,contact_response_version,
				provider,'0000000000',1,false FROM logical_alert_notifications WHERE id=$2`, id, fixture.Single)
		s2Exec(t, f.s2Fixture, `INSERT INTO logical_alert_notification_members(notification_id,alert_id,service_id,stage_entry_id)
			SELECT $1,alert_id,service_id,stage_entry_id FROM logical_alert_notification_members WHERE notification_id=$2`, id, fixture.Single)
		s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_delivery_attempts(id,notification_id,provider_account_digest,recipient_digest,status)
			VALUES ($1,$2,decode(repeat('AA',32),'hex'),decode(repeat('BB',32),'hex'),$3)`, attempt, id, state)
		if state == "failed" {
			s2Exec(t, f.s2Fixture, `INSERT INTO alert_notification_delivery_status_events(attempt_id,status)
				VALUES ($1,'failed')`, attempt)
		}
	}
	cfg := f.h.Config()
	cfg.Maintenance.AlertCleanupDays = 1
	var projectedDenials atomic.Int32
	f.h.RestartGoAlertWithAppCfgHook(func(c *app.Config) {
		c.InitialConfig = &cfg
		c.LegacyLogger.AddErrorMapper(func(ctx context.Context, err error) context.Context {
			if errors.Is(err, sql.ErrNoRows) && log.ContextFields(ctx)["DiagnosticPolicy"] == "graphql_closed_projection" {
				projectedDenials.Add(1)
			}
			return ctx
		})
	})
	require.Eventually(t, func() bool {
		return s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM alerts WHERE id = $1`, fixture.Removed) == "0"
	}, 15*time.Second, 100*time.Millisecond)
	deleteGAlertContactMethod(t, f, "om", f.h.UUID("evidence-single-cm"))
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM outgoing_messages WHERE id=$1`, fixture.Single))
	require.Equal(t, "0", s2Scalar(t, f.s2Fixture, `SELECT count(*)::text FROM message_status_history WHERE message_id=$1`, fixture.Single))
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
	// The member deliberately submits a foreign alert in the batch feedback
	// mutation. Expect exactly one projected rejection in this generation.
	rejected := f.h.ExpectBackendError(sql.ErrNoRows.Error())
	output, err := cmd.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
	rejected()
	require.EqualValues(t, 1, projectedDenials.Load())
}
