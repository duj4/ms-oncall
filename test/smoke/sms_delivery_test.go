package smoke

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/test/smoke/harness"
)

type smsRecorder interface {
	Recorded() (int, int)
	Errors() chan error
}

// The mock expects TwiML or 204 even for a status-only callback. The
// handler returns an empty 200 on success. Match every observed response
// exactly, including the two updates that precede the terminal receipt.
func checkSMSCallbacks(t *testing.T, h *harness.Harness, failed bool) {
	t.Helper()
	const ok = "non-204 response on empty body: 200 OK"
	terminal := ok
	if failed {
		terminal = "non-2xx response: 503 Service Unavailable"
	}
	for _, want := range []string{ok, ok, terminal} {
		select {
		case err := <-h.Twilio(t).(smsRecorder).Errors():
			require.Truef(t, err != nil && err.Error() == want, "expected mock result %q", want)
		case <-time.After(5 * time.Second):
			t.Fatal("missing mock status callback result")
		}
	}
}

// Inspect the original mock and the fixture database after all writers have
// exited. An accepted attempt alone does not establish delivery.
func checkSMSDeliveries(t *testing.T, h *harness.Harness, db *sql.DB, messages ...harness.ExpectedSMS) {
	t.Helper()
	h.StopProducers()
	deliveries := make([]smsDelivery, len(messages))
	for i, sms := range messages {
		deliveries[i] = smsDelivery{sms, i + 1, singleServiceRoute}
	}
	checkRecordedDeliveries(t, h, db, deliveries)
}

type smsDelivery struct {
	sms     harness.ExpectedSMS
	alertID int
	route   ingressRoute
}

func checkRecordedDeliveries(t *testing.T, h *harness.Harness, db *sql.DB, deliveries []smsDelivery) {
	t.Helper()
	mock := h.Twilio(t).(smsRecorder)
	sent, calls := mock.Recorded()
	require.Equal(t, len(deliveries), sent)
	require.Zero(t, calls)
	require.Zero(t, len(mock.Errors()))
	var messagesCount, logical, members, attempts int
	require.NoError(t, db.QueryRow(`SELECT (SELECT count(*) FROM outgoing_messages),
		(SELECT count(*) FROM logical_alert_notifications),
		(SELECT count(*) FROM logical_alert_notification_members),
		(SELECT count(*) FROM alert_notification_delivery_attempts)`).Scan(&messagesCount, &logical, &members, &attempts))
	require.Equal(t, sent, messagesCount)
	require.Equal(t, sent, logical)
	require.Equal(t, sent, members)
	require.Equal(t, sent, attempts)
	seen := make(map[string]bool)
	for _, delivery := range deliveries {
		external := delivery.sms.(interface{ ID() string }).ID()
		require.True(t, external != "" && !seen[external], "missing or duplicate mock message ID")
		seen[external] = true
		digest := sha256.Sum256([]byte(external))
		providerID := notification.ProviderMessageID{ProviderName: twilio.DestTypeTwilioSMS, ExternalID: external}
		var delivered bool
		require.NoError(t, db.QueryRow(`SELECT EXISTS (
				SELECT FROM outgoing_messages m
				JOIN logical_alert_notifications n ON n.id=m.id AND n.user_id=m.user_id AND n.contact_method_id=m.contact_method_id
				JOIN logical_alert_notification_members member ON member.notification_id=n.id AND member.alert_id=m.alert_id
					AND member.service_id=m.service_id AND member.stage_entry_id=m.stage_entry_id
				JOIN alerts a ON a.id=m.alert_id AND a.service_id=m.service_id
				JOIN services s ON s.id=m.service_id AND s.organization_id=n.organization_id
				JOIN user_organization_assignments u ON u.user_id=n.user_id AND u.effective_normal_organization_id=s.organization_id
				JOIN user_contact_methods c ON c.id=n.contact_method_id AND c.user_id=u.user_id
				JOIN alert_notification_delivery_attempts d ON d.notification_id=n.id
				WHERE m.alert_id=$1 AND m.provider_msg_id=$2 AND d.provider_message_digest=$3
				AND n.user_id=$4 AND n.contact_method_id=$5 AND n.provider=$6
				AND s.id=$7 AND s.organization_id=$8 AND c.type='SMS'
				AND u.organization_role='ORG_MEMBER' AND NOT c.pending AND NOT c.disabled
				AND n.first_accepted_at IS NOT NULL AND d.confirmed_at IS NOT NULL AND d.status='accepted'
				AND m.last_status='delivered' AND m.retry_count=0 AND m.next_retry_at IS NULL
				AND (SELECT count(*) FROM alert_notification_delivery_status_events WHERE attempt_id=d.id AND status='delivered')=1
				AND EXISTS (SELECT FROM message_status_history WHERE message_id=m.id AND status='delivered')
				AND (SELECT count(*) FROM alert_logs WHERE alert_id=m.alert_id AND event='notification_sent'
					AND sub_user_id=n.user_id AND meta->>'MessageID'=n.id::text)=1
			)`, delivery.alertID, providerID, digest[:], h.UUID(delivery.route.user), h.UUID(delivery.route.contact),
			twilio.DestTypeTwilioSMS, h.UUID(delivery.route.service), harness.SmokeOrganizationID).Scan(&delivered))
		require.Truef(t, delivered, "delivery for alert %d", delivery.alertID)
	}
	t.Logf("after shutdown: %d mock SMS matched to messages, frozen members, accepted attempts, delivery events and logs", sent)
}

func TestSMSDeliveryReceiptLocks(t *testing.T) {
	t.Parallel()
	// Fail the first delivered callback after the attempt update and event insert.
	// The sequence witnesses execution even though the transaction rolls back.
	h := harness.NewHarness(t, genericAPISQL+`
		CREATE SEQUENCE delivery_injections;
		CREATE FUNCTION reject_first_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		IF nextval('delivery_injections')=1 THEN RAISE EXCEPTION 'synthetic receipt rollback'; END IF;
		RETURN NEW;
		END $$;
		CREATE TRIGGER reject_first_delivery AFTER INSERT ON alert_notification_delivery_status_events
		FOR EACH ROW WHEN (NEW.status='delivered') EXECUTE FUNCTION reject_first_delivery();`, "")
	defer h.Close()
	db, err := h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	rejected := h.ExpectBackendError("confirm SMS attempt: ERROR: synthetic receipt rollback (SQLSTATE P0001)")
	alert := h.CreateAlert(h.UUID("sid"), "delivery contention")
	sms := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("delivery contention")
	rejected()
	checkSMSCallbacks(t, h, true)

	var id, attempt uuid.UUID
	var accepted, confirmed time.Time
	require.NoError(t, db.QueryRow(`SELECT m.id,d.id,n.first_accepted_at,d.confirmed_at
		FROM outgoing_messages m JOIN logical_alert_notifications n ON n.id=m.id
		JOIN alert_notification_delivery_attempts d ON d.notification_id=m.id
		WHERE m.alert_id=$1 AND m.last_status='queued_remotely' AND d.status='accepted'
		AND (SELECT is_called AND last_value=1 FROM delivery_injections)
		AND NOT EXISTS (SELECT FROM alert_notification_delivery_status_events WHERE attempt_id=d.id AND status='delivered')
		AND NOT EXISTS (SELECT FROM message_status_history WHERE message_id=m.id AND status='delivered')`, alert.ID()).Scan(&id, &attempt, &accepted, &confirmed))
	t.Log("mock observed HTTP 503, delivered event rolled back and message stayed queued")
	receipt := notification.DeliveryReceipt{
		Provider: twilio.DestTypeTwilioSMS, Account: h.Config().Twilio.AccountSID,
		Recipient: h.Phone("1"), Route: sms.From(), AttemptID: attempt,
		ExternalID: sms.(interface{ ID() string }).ID(), State: notification.StateDelivered,
	}

	// Reproduce ingress's Service lock. The receipt must get as far as
	// the attempt even while ingress holds the Service. An Alert deletion
	// must wait, but the KEY SHARE needed by duplicate logging must succeed.
	ctx, cancel := context.WithTimeout(h.Config().Context(t.Context()), 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, gadb.New(tx).Alert_LockService(ctx, uuid.MustParse(h.UUID("sid"))))
	blocker, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback() }()
	var pid int
	require.NoError(t, blocker.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM alert_notification_delivery_attempts WHERE id=$1 FOR UPDATE`, attempt).Scan(&pid))
	pending, stop := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() {
		defer close(result)
		result <- h.App().Engine.ConfirmDelivery(pending, receipt)
	}()
	defer func() { stop(); <-result }()
	var waiter int
	require.Eventually(t, func() bool {
		return db.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE datname=current_database()
				AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%SELECT provider_message_digest, route_digest%'`, pid).Scan(&waiter) == nil
	}, 4*time.Second, 10*time.Millisecond)
	_, err = db.ExecContext(ctx, `SELECT id FROM alerts WHERE id=$1 FOR UPDATE NOWAIT`, alert.ID())
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "55P03", pgErr.Code)
	_, err = tx.ExecContext(ctx, `SELECT id FROM alerts WHERE id=$1 FOR KEY SHARE NOWAIT`, alert.ID())
	require.NoError(t, err)
	stop()
	require.ErrorIs(t, <-result, context.Canceled)
	require.Eventually(t, func() bool {
		var released bool
		return db.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT FROM pg_stat_activity WHERE pid=$1 AND xact_start IS NOT NULL)`, waiter).Scan(&released) == nil && released
	}, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, blocker.Commit())
	t.Log("receipt waited on attempt, compatible with ingress log, excluded deletion and released on cancellation")

	path := "/api/v2/twilio/message/status?attemptID=" + attempt.String() + "&msgID=" + id.String()
	form := url.Values{"MessageStatus": {"delivered"}, "MessageSid": {receipt.ExternalID}, "From": {receipt.Route}, "To": {receipt.Recipient}}
	// Reject both an unknown attempt and mismatches to this bound attempt.
	for _, wrong := range []string{"attempt", "To", "From", "MessageSid"} {
		badPath := path
		bad := url.Values{}
		for k := range form {
			bad.Set(k, form.Get(k))
		}
		switch wrong {
		case "attempt":
			badPath = "/api/v2/twilio/message/status?attemptID=" + uuid.NewString() + "&msgID=" + id.String()
		case "MessageSid":
			bad.Set(wrong, "SMffffffffffffffffffffffffffffffff")
		default:
			bad.Set(wrong, h.Phone("other"))
		}
		unavailable := h.ExpectBackendError("confirm SMS attempt: notification response is unavailable")
		code, _ := postSignedTwilioForm(t, h, badPath, bad)
		require.Equal(t, http.StatusBadRequest, code, wrong)
		unavailable()
	}
	var stillQueued bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT last_status='queued_remotely' AND
		(SELECT last_value=1 FROM delivery_injections)
		FROM outgoing_messages WHERE id=$1`, id).Scan(&stillQueued))
	require.True(t, stillQueued)
	// Successful replay must commit while the same Service lock is still held.
	for range 2 {
		code, _ := postSignedTwilioForm(t, h, path, form)
		require.Equal(t, http.StatusOK, code)
	}
	require.NoError(t, tx.Commit())
	checkSMSDeliveries(t, h, db, sms)
	var unchanged bool
	require.NoError(t, db.QueryRow(`SELECT n.first_accepted_at=$2 AND d.confirmed_at=$3 AND
		(SELECT last_value=2 FROM delivery_injections)
		FROM alert_notification_delivery_attempts d JOIN logical_alert_notifications n ON n.id=d.notification_id
		WHERE d.id=$1`, attempt, accepted, confirmed).Scan(&unchanged))
	require.True(t, unchanged)
	t.Log("unknown attempt and recipient, route and SID mismatches rejected, retry and replay returned 200 with one delivery event")
}
