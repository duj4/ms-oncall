package smoke

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/smtp"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
)

func openSMTPClient(t *testing.T, addr string, implicit *tls.Config) *smtp.Client {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(15*time.Second)))
	if implicit != nil {
		c = tls.Client(c, implicit)
	}
	client, err := smtp.NewClient(c, "127.0.0.1")
	require.NoError(t, err)
	return client
}

func smtpEnvelope(t *testing.T, client *smtp.Client, from, to string) {
	t.Helper()
	require.NoError(t, client.Mail(from))
	if client.Rcpt(to) != nil {
		t.Fatal("expected SMTP recipient acceptance")
	}
}

func smtpChunk(t *testing.T, client *smtp.Client, data string, last bool) {
	t.Helper()
	flag := ""
	if last {
		flag = " LAST"
	}
	_, err := fmt.Fprintf(client.Text.W, "BDAT %d%s\r\n%s", len(data), flag, data)
	require.NoError(t, err)
	require.NoError(t, client.Text.W.Flush())
	_, _, err = client.Text.ReadResponse(250)
	require.NoError(t, err)
}

func smtpMessage(t *testing.T, client *smtp.Client, data string) {
	t.Helper()
	w, err := client.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, data)
	require.NoError(t, err)
	require.NoError(t, w.Close())
}

func TestApplicationSMTPImplicitTLS(t *testing.T) { checkSMTPReuse(t, true) }
func TestApplicationSMTPStartTLS(t *testing.T)    { checkSMTPReuse(t, false) }

func checkSMTPReuse(t *testing.T, implicit bool) {
	f := newKeyLifecycleFixture(t)
	a := f.issue(t, "mail A", "email", "")
	var b lifecycleKey
	// The fixture's second service belongs to a different organization.
	require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(), `
		INSERT INTO integration_keys (service_id, name, type) VALUES ($1, 'mail B', 'email')
		RETURNING id, audit_resource_id`, f.h.UUID("service-b")).Scan(&b.Credential, &b.ID))

	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	cfg := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
	o := newRequestOwner(t, f.h, nil, func(c *app.Config, _ *requestOwner) {
		c.TLSConfigSMTP = &tls.Config{Certificates: cert.TLS.Certificates}
		if implicit {
			c.SMTPListenAddrTLS, c.SMTPListenAddr = c.SMTPListenAddr, ""
		}
	})
	var client *smtp.Client
	if implicit {
		client = openSMTPClient(t, o.SMTPAddr(), cfg)
	} else {
		client = openSMTPClient(t, o.SMTPAddr(), nil)
		require.NoError(t, client.StartTLS(cfg))
	}
	state, ok := client.TLSConnectionState()
	require.True(t, ok && state.HandshakeComplete && len(state.VerifiedChains) > 0)
	for ext, want := range map[string]bool{"CHUNKING": true, "BINARYMIME": false, "AUTH": false} {
		got, _ := client.Extension(ext)
		require.Equal(t, want, got, ext)
	}
	db, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()

	// Share an explicit dedup value across services. Neither a reset nor
	// a completed transaction may leave a recipient or sender behind.
	const fromA, fromB = "first@example.test", "second@example.test"
	domain := "@" + f.h.Config().EmailIngressDomain()
	toA, toB := a.Credential+"+shared"+domain, b.Credential+"+shared"+domain
	smtpEnvelope(t, client, fromA, toA)
	smtpChunk(t, client, "Subject: Discard\r\n\r\naborted", false)
	require.NoError(t, client.Reset())
	smtpEnvelope(t, client, fromB, toB)
	smtpChunk(t, client, "Subject: Second\r\n\r\n", false)
	smtpChunk(t, client, "beta\r\n", true)
	smtpEnvelope(t, client, fromA, toA)
	smtpMessage(t, client, "Subject: First\r\n\r\nalpha\r\n")
	smtpEnvelope(t, client, fromB, toB)
	smtpMessage(t, client, "Subject: Changed\r\n\r\nsame explicit key\r\n")
	for range 2 {
		smtpEnvelope(t, client, fromA, a.Credential+domain)
		smtpMessage(t, client, "Subject: Auto\r\n\r\ndefault key\r\n")
	}

	wait := o.stop(t, o.SMTPAddr(), false)
	o.held(t)
	require.NoError(t, client.Quit())
	o.joined(t, wait)
	var count int
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT count(*) FROM alerts").Scan(&count))
	require.Equal(t, 3, count)
	for _, row := range []struct {
		service, id, subject, sender, body, dedup string
		duplicates                                int
	}{
		{"service-a", a.ID, "First", fromA, "alpha", "user:1:shared", 0},
		{"service-b", b.ID, "Second", fromB, "beta", "user:1:shared", 1},
		{"service-a", a.ID, "Auto", fromA, "default key", "auto:1:%", 1},
	} {
		var created, duplicates int
		err := db.QueryRowContext(t.Context(), `
			SELECT count(*) FILTER (WHERE l.event='created'), count(*) FILTER (WHERE l.event='duplicate_suppressed')
			FROM alerts a JOIN alert_logs l ON l.alert_id=a.id
			WHERE a.service_id=$1 AND a.summary=$2 AND a.source='email' AND a.dedup_key LIKE $3
			  AND rtrim(a.details, E'\r\n')=$4 AND l.sub_integration_key_audit_id=$5 AND l.sub_integration_key_id IS NULL`,
			f.h.UUID(row.service), row.subject, row.dedup, "From: <"+row.sender+">\n\n"+row.body, row.id).Scan(&created, &duplicates)
		require.NoError(t, err)
		require.Equal(t, 1, created, row.subject)
		require.Equal(t, row.duplicates, duplicates, row.subject)
	}
	t.Logf("verified TLS implicit=%t, reused connection, 2 services, 3 alerts and 2 suppressions after Done", implicit)
}

func TestApplicationSMTPRecipientBoundary(t *testing.T) {
	f := newKeyLifecycleFixture(t)
	active := f.issue(t, "allowed", "email", "")
	expiring := f.issue(t, "expires", "email", ",lifetimeDays:1")
	revoked := f.issue(t, "revoked", "email", "")
	require.Empty(t, f.revoke(t, revoked.ID).Errors)
	f.setClock(t, expiring.Lifecycle.ExpiresAt)
	const alias = "alias.example.test"
	o := newRequestOwner(t, f.h, nil, func(c *app.Config, _ *requestOwner) {
		c.SMTPAdditionalDomains = alias
	})
	client := openSMTPClient(t, o.SMTPAddr(), nil)
	db, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	const sender = "sender@example.test"
	domain := f.h.Config().EmailIngressDomain()
	for _, tc := range []struct {
		local, domain string
		code          int
	}{
		{active.Credential, "unlisted.example.test", 550},
		{active.ID, domain, 550},
		{f.h.UUID("generic-a"), domain, 550},
		{revoked.Credential, alias, 550},
		{expiring.Credential, domain, 550},
		{"invalid", domain, 501},
	} {
		require.NoError(t, client.Mail(sender))
		err := client.Rcpt(tc.local + "@" + tc.domain)
		var reply *textproto.Error
		if !errors.As(err, &reply) || reply.Code != tc.code || strings.Contains(reply.Msg, tc.local) {
			t.Fatal("unexpected recipient reply")
		}
		if _, err := client.Data(); !errors.As(err, &reply) || reply.Code != 502 {
			t.Fatal("expected DATA rejection without an accepted recipient")
		}
		require.NoError(t, client.Reset())
	}
	var total int
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT count(*) FROM alerts").Scan(&total))
	require.Zero(t, total)
	smtpEnvelope(t, client, sender, active.Credential+"@"+strings.ToUpper(alias))
	smtpMessage(t, client, "Subject: Alias\r\n\r\naccepted\r\n")
	require.NoError(t, client.Quit())
	o.joined(t, o.stop(t, o.SMTPAddr(), false))
	var matched int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT count(*), count(*) FILTER (
		WHERE service_id=$1 AND source='email' AND summary='Alias') FROM alerts`,
		f.h.UUID("service-a")).Scan(&total, &matched))
	require.Equal(t, 1, total)
	require.Equal(t, 1, matched)
	t.Log("six RCPT denials, allowed alias accepted, persisted=1 after Done")
}
