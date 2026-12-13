package smoke

import (
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"net/smtp"
	"net/textproto"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
)

const envelopeSender = "receiver-test@example.test"

type envelopeAlert struct {
	service, subject, dedup string
	duplicates              int
}

// Check the entire fixture after shutdown, including the actor and organization
// of every creation and duplicate suppression. Never print a recipient address.
func checkEnvelopeAlerts(t *testing.T, f keyLifecycleFixture, a, b lifecycleKey, want ...envelopeAlert) {
	t.Helper()
	db, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	rows, err := db.QueryContext(t.Context(), `
        SELECT CASE a.service_id WHEN $1 THEN 'A' WHEN $2 THEN 'B' ELSE 'other' END,
            a.summary,a.dedup_key,a.details,a.source,
            count(*) FILTER (WHERE l.event='created'),
            count(*) FILTER (WHERE l.event='duplicate_suppressed'),
            bool_and((
                l.audit_target_organization_id=s.organization_id AND
                l.sub_integration_key_id IS NULL AND
                l.sub_integration_key_audit_id=CASE a.service_id WHEN $1 THEN $3::uuid WHEN $2 THEN $4::uuid END AND
                l.product_audit->>'actor_id'=l.sub_integration_key_audit_id::text AND
                l.product_audit->>'actor_kind'='machine' AND
                l.product_audit->>'operation'='alert.integration_ingress' AND
                l.product_audit->>'outcome'='committed'
            ) IS TRUE)
        FROM alerts a JOIN services s ON s.id=a.service_id
        LEFT JOIN alert_logs l ON l.alert_id=a.id AND l.event IN ('created','duplicate_suppressed')
        GROUP BY a.id`, f.h.UUID("service-a"), f.h.UUID("service-b"), a.ID, b.ID)
	require.NoError(t, err)
	defer rows.Close()
	var got []envelopeAlert
	for rows.Next() {
		var row envelopeAlert
		var details, source string
		var created int
		var audited bool
		require.NoError(t, rows.Scan(&row.service, &row.subject, &row.dedup, &details, &source, &created, &row.duplicates, &audited))
		require.Equal(t, "email", source)
		require.Equal(t, "From: <"+envelopeSender+">\n\nbody "+row.subject, details, "unexpected sender or body for service %s, subject %s", row.service, row.subject)
		require.Equal(t, 1, created)
		require.True(t, audited)
		if strings.HasPrefix(row.dedup, "auto:") {
			require.Equal(t, fmt.Sprintf("auto:1:%x", sha512.Sum512([]byte(row.subject+"\n"+details))), row.dedup)
			row.dedup = "auto"
		}
		got = append(got, row)
	}
	require.NoError(t, rows.Err())
	t.Logf("stored alerts after shutdown (service, subject, key, suppressions): %v", got)
	require.ElementsMatch(t, want, got)
}

func envelopeKeys(t *testing.T, f keyLifecycleFixture) (lifecycleKey, lifecycleKey) {
	t.Helper()
	a := f.issue(t, "recipient A", "email", "")
	var b lifecycleKey
	require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(), `
        INSERT INTO integration_keys (service_id,name,type)
        SELECT b.id,'recipient B','email' FROM services a, services b
        WHERE a.id=$1 AND b.id=$2 AND a.organization_id<>b.organization_id
        RETURNING id,audit_resource_id`, f.h.UUID("service-a"), f.h.UUID("service-b")).Scan(&b.Credential, &b.ID))
	return a, b
}

func expectRecipient(t *testing.T, c *smtp.Client, address string, want int) {
	t.Helper()
	require.NoError(t, c.Text.PrintfLine("RCPT TO:<%s>", address))
	code, msg, err := c.Text.ReadResponse(0)
	local, _, _ := strings.Cut(address, "@")
	if err != nil || code != want || (code >= 400 && strings.Contains(msg, local)) {
		t.Fatalf("unexpected recipient reply (code %d, expected %d)", code, want)
	}
}

func envelopeBody(subject string) string {
	return "Subject: " + subject + "\r\n\r\nbody " + subject + "\r\n"
}

func TestSMTPRecipientLimitDefault(t *testing.T) { checkRecipientLimit(t, false) }
func TestSMTPRecipientLimitZero(t *testing.T)    { checkRecipientLimit(t, true) }

func checkRecipientLimit(t *testing.T, zero bool) {
	t.Helper()
	f := newKeyLifecycleFixture(t)
	a, b := envelopeKeys(t, f)
	o := newRequestOwner(t, f.h, nil, func(c *app.Config, _ *requestOwner) {
		require.Equal(t, 1, c.SMTPMaxRecipients)
		if zero {
			c.SMTPMaxRecipients = 0
		}
	})
	c := openSMTPClient(t, o.SMTPAddr(), nil)
	domain := "@" + f.h.Config().EmailIngressDomain()
	require.NoError(t, c.Mail(envelopeSender))
	expectRecipient(t, c, a.Credential+"+one"+domain, 250)
	smtpMessage(t, c, envelopeBody("First"))
	for _, tc := range []struct{ subject, accepted, rejected string }{
		{"Second", "+two", "+three"},
		// The rejected suffix must not turn this alert into a duplicate of First.
		{"Third", "+four", "+one"},
		{"NoSuffix", "+five", ""},
		{"Auto", "", "+one"},
	} {
		require.NoError(t, c.Mail(envelopeSender))
		expectRecipient(t, c, a.Credential+tc.accepted+domain, 250)
		expectRecipient(t, c, b.Credential+tc.rejected+domain, 452)
		smtpMessage(t, c, envelopeBody(tc.subject))
	}
	require.NoError(t, c.Quit())
	o.joined(t, o.stop(t, o.SMTPAddr(), false))
	checkEnvelopeAlerts(t, f, a, b,
		envelopeAlert{"A", "First", "user:1:one", 0},
		envelopeAlert{"A", "Second", "user:1:two", 0},
		envelopeAlert{"A", "Third", "user:1:four", 0},
		envelopeAlert{"A", "NoSuffix", "user:1:five", 0},
		envelopeAlert{"A", "Auto", "auto", 0})
}

func TestSMTPRejectedRecipientIsolation(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	a, b := envelopeKeys(t, f)
	expired := f.issue(t, "expired", "email", ",lifetimeDays:1")
	revoked := f.issue(t, "revoked", "email", "")
	require.Empty(t, f.revoke(t, revoked.ID).Errors)
	f.setClock(t, expired.Lifecycle.ExpiresAt)
	o := newRequestOwner(t, f.h, nil, func(c *app.Config, _ *requestOwner) { c.SMTPMaxRecipients = 2 })
	c := openSMTPClient(t, o.SMTPAddr(), nil)
	domain := "@" + f.h.Config().EmailIngressDomain()
	var want []envelopeAlert
	for _, tc := range []struct {
		subject, address string
		code             int
	}{
		{"Invalid", "invalid+other" + domain, 501},
		{"Domain", b.Credential + "+other@unlisted.example.test", 550},
		{"Management", a.ID + "+other" + domain, 550},
		{"Type", f.h.UUID("generic-a") + "+other" + domain, 550},
		{"Revoked", revoked.Credential + domain, 550},
		{"Expired", expired.Credential + "+other" + domain, 550},
	} {
		require.NoError(t, c.Mail(envelopeSender))
		expectRecipient(t, c, a.Credential+"+"+tc.subject+domain, 250)
		expectRecipient(t, c, tc.address, tc.code)
		smtpMessage(t, c, envelopeBody(tc.subject))
		want = append(want, envelopeAlert{"A", tc.subject, "user:1:" + tc.subject, 0})
	}
	require.NoError(t, c.Quit())
	o.joined(t, o.stop(t, o.SMTPAddr(), false))
	checkEnvelopeAlerts(t, f, a, b, want...)
}

func TestSMTPMultipleRecipients(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	a, b := envelopeKeys(t, f)
	o := newRequestOwner(t, f.h, nil, func(c *app.Config, _ *requestOwner) { c.SMTPMaxRecipients = 2 })
	c := openSMTPClient(t, o.SMTPAddr(), nil)
	domain := "@" + f.h.Config().EmailIngressDomain()
	pair := func(first, second string) {
		t.Helper()
		require.NoError(t, c.Mail(envelopeSender))
		expectRecipient(t, c, a.Credential+first+domain, 250)
		expectRecipient(t, c, b.Credential+second+domain, 250)
	}
	pair("+discard", "+discard")
	smtpChunk(t, c, envelopeBody("Discard"), false)
	require.NoError(t, c.Reset())
	pair("+two", "+three")
	smtpMessage(t, c, envelopeBody("Different"))
	pair("+same", "+same")
	smtpChunk(t, c, envelopeBody("Shared"), true)
	for range 2 {
		pair("", "+explicit")
		smtpChunk(t, c, envelopeBody("Mixed"), true)
	}
	require.NoError(t, c.Mail(envelopeSender))
	expectRecipient(t, c, b.Credential+domain, 250)
	smtpMessage(t, c, envelopeBody("Fresh"))
	require.NoError(t, c.Quit())
	o.joined(t, o.stop(t, o.SMTPAddr(), false))
	checkEnvelopeAlerts(t, f, a, b,
		envelopeAlert{"A", "Different", "user:1:two", 0},
		envelopeAlert{"B", "Different", "user:1:three", 0},
		envelopeAlert{"A", "Shared", "user:1:same", 0},
		envelopeAlert{"B", "Shared", "user:1:same", 0},
		envelopeAlert{"A", "Mixed", "auto", 1},
		envelopeAlert{"B", "Mixed", "user:1:explicit", 1},
		envelopeAlert{"B", "Fresh", "auto", 0})
}

func TestSMTPRecipientPartialCommit(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	a, b := envelopeKeys(t, f)
	// Only the second service fails. The first commit survives the 451.
	_, err := f.h.App().DB().ExecContext(t.Context(), fmt.Sprintf(
		"ALTER TABLE alerts ADD CONSTRAINT reject_second CHECK (service_id <> '%s'::uuid)", f.h.UUID("service-b")))
	require.NoError(t, err)
	o := newRequestOwner(t, f.h, nil, func(c *app.Config, _ *requestOwner) { c.SMTPMaxRecipients = 2 })
	c := openSMTPClient(t, o.SMTPAddr(), nil)
	domain := "@" + f.h.Config().EmailIngressDomain()
	require.NoError(t, c.Mail(envelopeSender))
	expectRecipient(t, c, a.Credential+"+first"+domain, 250)
	expectRecipient(t, c, b.Credential+"+second"+domain, 250)
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, envelopeBody("Partial"))
	require.NoError(t, err)
	var reply *textproto.Error
	if !errors.As(w.Close(), &reply) || reply.Code != 451 {
		t.Fatal("expected temporary delivery failure")
	}
	require.NoError(t, c.Quit())
	o.joined(t, o.stop(t, o.SMTPAddr(), false))
	checkEnvelopeAlerts(t, f, a, b, envelopeAlert{"A", "Partial", "user:1:first", 0})
}

// A second MAIL must not pair a new sender with an earlier recipient.
// The client can finish the original message or explicitly abandon it.
func TestSMTPNestedMail(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	a, b := envelopeKeys(t, f)
	o := newRequestOwner(t, f.h, nil, func(*app.Config, *requestOwner) {})
	c := openSMTPClient(t, o.SMTPAddr(), nil)
	domain := "@" + f.h.Config().EmailIngressDomain()
	begin := func(suffix string) {
		t.Helper()
		require.NoError(t, c.Mail(envelopeSender))
		expectRecipient(t, c, a.Credential+suffix+domain, 250)
		var reply *textproto.Error
		if err := c.Mail("replacement@example.test"); !errors.As(err, &reply) || reply.Code != 503 {
			t.Error("expected 503 for overlapping MAIL")
		}
	}
	begin("+original")
	smtpMessage(t, c, envelopeBody("Original"))
	begin("+discard")
	require.NoError(t, c.Reset())
	require.NoError(t, c.Mail(envelopeSender))
	expectRecipient(t, c, b.Credential+"+next"+domain, 250)
	smtpChunk(t, c, envelopeBody("Next"), true)
	require.NoError(t, c.Quit())
	o.joined(t, o.stop(t, o.SMTPAddr(), false))
	checkEnvelopeAlerts(t, f, a, b,
		envelopeAlert{"A", "Original", "user:1:original", 0},
		envelopeAlert{"B", "Next", "user:1:next", 0})
}
