package smoke

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
)

type smtpProbe struct {
	*requestBarrier
	mode    string
	created atomic.Int32
	fault   atomic.Pointer[pgconn.PgError]
}
type smtpProbeKey struct{}

func (p *smtpProbe) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if p.mode == "before" && p.armed.Load() && strings.EqualFold(q.SQL, "begin") && callerContains("smtpsrv.(*Session).Data") {
		p.block()
	}
	if p.mode == "fault" && strings.Contains(q.SQL, "IntKeyGetServiceID") && p.armed.Load() {
		if _, err := c.PgConn().Exec(ctx, "set lock_timeout='700ms'").ReadAll(); err != nil {
			return ctx
		}
		return context.WithValue(ctx, smtpProbeKey{}, p)
	}
	return ctx
}
func (p *smtpProbe) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	var e *pgconn.PgError
	if ctx.Value(smtpProbeKey{}) == p && errors.As(q.Err, &e) {
		p.fault.Store(e)
	}
}
func (p *smtpProbe) Levels() []logrus.Level { return logrus.AllLevels }
func (p *smtpProbe) Fire(e *logrus.Entry) error {
	if strings.Contains(e.Message, "Alert created.") {
		p.created.Add(1)
		if p.mode == "after" {
			p.block()
		}
	}
	return nil
}

func TestApplicationSMTPGrace(t *testing.T)       { checkSMTPDrain(t, "grace") }
func TestApplicationSMTPPartial(t *testing.T)     { checkSMTPDrain(t, "partial") }
func TestApplicationSMTPBeforeWrite(t *testing.T) { checkSMTPDrain(t, "before") }
func TestApplicationSMTPAfterCommit(t *testing.T) { checkSMTPDrain(t, "after") }
func TestApplicationSMTPDisconnect(t *testing.T)  { checkSMTPDrain(t, "disconnect") }
func TestApplicationSMTPFailure(t *testing.T)     { checkSMTPDrain(t, "fault") }

func checkSMTPDrain(t *testing.T, mode string) {
	f := newKeyLifecycleFixture(t)
	k := f.issue(t, "shutdown", "email", ",lifetimeDays:1")
	p := &smtpProbe{requestBarrier: newRequestBarrier(), mode: mode}
	var logs bytes.Buffer
	o := newRequestOwner(t, f.h, p, func(c *app.Config, o *requestOwner) {
		c.LegacyLogger.Logrus().AddHook(p)
		if mode == "fault" {
			c.LegacyLogger.SetOutput(io.MultiWriter(o, &logs))
			o.expected = func(e *logrus.Entry) bool {
				fault := p.fault.Load()
				err, _ := e.Data["error"].(error)
				if e.Level != logrus.ErrorLevel || fault == nil || fault.Code != "55P03" || !errors.Is(err, fault) || !p.armed.Load() {
					return false
				}
				p.block()
				return true
			}
		}
	})
	unblock := sync.OnceFunc(func() { close(p.release) })
	defer unblock()
	db, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	count := func() int {
		var n int
		if db.QueryRowContext(t.Context(), "select count(*) from alerts where summary='SMTP shutdown ownership'").Scan(&n) != nil {
			t.Fatal("read committed alerts")
		}
		return n
	}
	require.Zero(t, count())
	addr := o.SMTPAddr()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Now().Add(18*time.Second)))
	client, err := smtp.NewClient(c, "localhost")
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	require.NoError(t, client.Mail("sender@example.test"))
	recipient := k.Credential + "@" + f.h.Config().EmailIngressDomain()
	if mode == "fault" {
		bad := client.Rcpt("00000000-0000-0000-0000-000000000001@" + f.h.Config().EmailIngressDomain())
		var denied *textproto.Error
		if !errors.As(bad, &denied) || denied.Code != 550 {
			t.Fatal("expected recipient denial")
		}
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(t.Context(), "lock table integration_keys in access exclusive mode")
		require.NoError(t, err)
		p.armed.Store(true)
		result := make(chan error, 1)
		go func() { result <- client.Rcpt(recipient) }()
		receiveBackground(t, p.in, 6*time.Second)
		wait := o.stop(t, addr, false)
		o.held(t)
		require.NoError(t, tx.Rollback())
		unblock()
		var temporary *textproto.Error
		if !errors.As(receiveBackground(t, result, 4*time.Second), &temporary) || temporary.Code != 451 {
			t.Fatal("expected temporary SMTP failure")
		}
		require.NoError(t, client.Quit())
		o.joined(t, wait)
		require.Zero(t, count())
		require.False(t, p.elapsed.Load())
		// Inspect the serialized error without echoing the log or the envelope.
		if !bytes.Contains(logs.Bytes(), []byte("55P03")) ||
			bytes.Contains(logs.Bytes(), []byte(k.Credential)) ||
			bytes.Contains(logs.Bytes(), []byte("sender@example.test")) {
			t.Fatal("expected a database error log without SMTP credentials or sender")
		}
		t.Log("RCPT 550 then real SQLSTATE 55P03 at ERROR, 451, persisted=0, logger and connection joined")
		return
	}
	if client.Rcpt(recipient) != nil {
		t.Fatal("synthetic RCPT failed")
	}
	w, err := client.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: SMTP shutdown ownership\r\n\r\nsynthetic\r\n")
	require.NoError(t, err)
	require.NoError(t, client.Text.W.Flush())
	p.armed.Store(true)
	final := make(chan error, 1)
	if mode == "before" || mode == "after" {
		go func() { final <- w.Close() }()
		receiveBackground(t, p.in, 6*time.Second)
		if mode == "after" {
			require.Equal(t, 1, count())
		} else {
			require.Zero(t, count())
		}
	}
	deadline := mode == "before" || mode == "after" || mode == "partial"
	wait := o.stop(t, addr, deadline)
	status := "client closed"
	switch mode {
	case "grace":
		o.held(t)
		require.NoError(t, w.Close())
		status = "250"
		require.NoError(t, client.Quit())
	case "disconnect":
		o.held(t)
		require.NoError(t, client.Close())
	case "partial":
		// A waiter can time out before the socket actually closes.
		// Never supply the terminator in this incomplete DATA case.
		require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err := client.Text.ReadLine()
		require.ErrorIs(t, err, io.EOF)
		status = err.Error()
	case "before", "after":
		o.held(t)
		// net/smtp reads the final DATA response in Close. A timeout or
		// an SMTP rejection does not prove the server closed the socket.
		err := receiveBackground(t, final, 4*time.Second)
		require.ErrorIs(t, err, io.EOF)
		status = err.Error()
		unblock()
	}
	o.joined(t, wait)
	require.False(t, p.elapsed.Load())
	expected := 1
	if mode == "partial" || mode == "disconnect" {
		expected = 0
	}
	require.Equal(t, expected, count())
	require.Equal(t, int32(expected), p.created.Load())
	t.Logf("DATA mode=%s status=%s persisted=%d, connection and callback joined before release", mode, status, expected)
}

func TestApplicationBDATComplete(t *testing.T)   { checkChunkAdmission(t, 0, false) }
func TestApplicationBDATShort(t *testing.T)      { checkChunkAdmission(t, 17, false) }
func TestApplicationBDATResetReuse(t *testing.T) { checkChunkAdmission(t, 0, true) }

func checkChunkAdmission(t *testing.T, missing int, reuse bool) {
	f := newKeyLifecycleFixture(t)
	k := f.issue(t, "chunked", "email", ",lifetimeDays:1")
	o := newRequestOwner(t, f.h, nil, func(*app.Config, *requestOwner) {})
	db, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()
	count := func() (total, matched int) {
		t.Helper()
		if db.QueryRowContext(t.Context(), `SELECT count(*), count(*) FILTER (WHERE
  summary='Chunk ownership' AND service_id=$1 AND details LIKE '%complete message%' AND details NOT LIKE '%discard%')
  FROM alerts WHERE summary IN ('Chunk ownership','Chunk discard')`, f.h.UUID("service-a")).Scan(&total, &matched) != nil {
			t.Fatal("read committed chunked messages")
		}
		return total, matched
	}
	c, err := net.DialTimeout("tcp", o.SMTPAddr(), 2*time.Second)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Now().Add(15*time.Second)))
	client, err := smtp.NewClient(c, "localhost")
	require.NoError(t, err)
	envelope := func(key lifecycleKey, from string) {
		t.Helper()
		require.NoError(t, client.Mail(from))
		if client.Rcpt(key.Credential+"@"+f.h.Config().EmailIngressDomain()) != nil {
			t.Fatal("synthetic RCPT failed")
		}
	}
	write := func(size int, flag, data string) {
		t.Helper()
		_, err := fmt.Fprintf(client.Text.W, "BDAT %d%s\r\n%s", size, flag, data)
		require.NoError(t, err)
		require.NoError(t, client.Text.W.Flush())
	}
	if reuse {
		old := f.issue(t, "discard", "email", ",lifetimeDays:1")
		envelope(old, "discard@example.test")
		const first = "Subject: Chunk discard\r\n\r\ndiscard"
		write(len(first), "", first)
		_, _, err = client.Text.ReadResponse(250)
		require.NoError(t, err)
		require.NoError(t, client.Reset())
	}
	envelope(k, "sender@example.test")
	const start = "Subject: Chunk ownership\r\n\r\ncomplete "
	const end = "message"
	write(len(start)+len(end)+missing, " LAST", start)
	wait := o.stop(t, o.SMTPAddr(), false)
	o.held(t)
	n, _ := count()
	require.Zero(t, n)
	_, err = io.WriteString(client.Text.W, end)
	require.NoError(t, err)
	require.NoError(t, client.Text.W.Flush())
	require.NoError(t, c.(*net.TCPConn).CloseWrite())
	code, _, err := client.Text.ReadResponse(0)
	require.NoError(t, err)
	o.joined(t, wait)
	n, matched := count()
	t.Logf("BDAT missing=%d reuse=%t status=%d persisted=%d matching=%d after Done", missing, reuse, code, n, matched)
	if missing > 0 {
		require.Equal(t, 451, code)
		require.Zero(t, n)
		return
	}
	require.Equal(t, 250, code)
	require.Equal(t, 1, n)
	require.Equal(t, 1, matched)
}
