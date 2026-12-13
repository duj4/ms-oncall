package smtpsrv

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/permission"
)

func testReceiver(created *atomic.Int32) Config {
	return Config{
		Domain: "localhost", MaxRecipients: 1,
		BackgroundContext: context.Background,
		AuthorizeFunc: func(ctx context.Context, _ string) (context.Context, error) {
			return permission.ServiceContext(ctx, "svc"), nil
		},
		CreateAlertFunc: func(context.Context, *alert.Alert) error { created.Add(1); return nil },
	}
}

func TestChunkedSessionShutdown(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	for _, mode := range []string{"last", "last-empty", "disconnect", "rset", "starttls", "implicit", "rset-zero", "hello", "short-implicit", "short-starttls", "handshake-failure", "reuse"} {
		t.Run(mode, func(t *testing.T) {
			var created atomic.Int32
			cfg := testReceiver(&created)
			cfg.TLSConfig = &tls.Config{Certificates: fixture.TLS.Certificates}
			server := NewServer(cfg)
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer l.Close()
			tlsCfg := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
			implicit := mode == "implicit" || mode == "short-implicit"
			if implicit {
				l = tls.NewListener(server.BeforeTLS(l), cfg.TLSConfig)
			}
			serve := make(chan error, 1)
			go func() { serve <- server.ServeSMTP(l) }()
			defer func() { _ = server.Shutdown(t.Context()) }()
			c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
			require.NoError(t, err)
			defer c.Close()
			require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
			if implicit {
				c = tls.Client(c, tlsCfg)
			}
			client, err := smtp.NewClient(c, "localhost")
			require.NoError(t, err)
			if mode == "short-starttls" {
				require.NoError(t, client.Hello("localhost"))
				err = client.Text.PrintfLine("STARTTLS")
				require.NoError(t, err)
				_, _, err = client.Text.ReadResponse(220)
				require.NoError(t, err)
				c = tls.Client(c, tlsCfg)
				require.NoError(t, c.(*tls.Conn).Handshake())
				client.Text = textproto.NewConn(c)
				err = client.Text.PrintfLine("EHLO localhost")
				require.NoError(t, err)
				_, _, err = client.Text.ReadResponse(250)
				require.NoError(t, err)
			}
			envelope := func() {
				t.Helper()
				require.NoError(t, client.Mail("test@localhost"))
				require.NoError(t, client.Rcpt("00000000-0000-0000-0000-000000000000@localhost"))
			}
			envelope()
			chunk := func(data, flag string) {
				t.Helper()
				_, err := fmt.Fprintf(client.Text.W, "BDAT %d%s\r\n%s", len(data), flag, data)
				require.NoError(t, err)
				require.NoError(t, client.Text.W.Flush())
				_, _, err = client.Text.ReadResponse(250)
				require.NoError(t, err)
			}
			if mode == "rset-zero" {
				chunk("", "")
			} else {
				chunk("Subject: chunked\r\n\r\nfirst", "")
			}
			require.Zero(t, created.Load())
			switch mode {
			case "last":
				chunk(" second\r\n", " LAST")
				require.NoError(t, client.Quit())
			case "last-empty":
				chunk("", " LAST")
				require.NoError(t, client.Quit())
			case "hello":
				err := client.Text.PrintfLine("EHLO localhost")
				require.NoError(t, err)
				_, _, err = client.Text.ReadResponse(250)
				require.NoError(t, err)
				require.NoError(t, client.Quit())
			case "handshake-failure":
				err := client.Text.PrintfLine("STARTTLS")
				require.NoError(t, err)
				_, _, err = client.Text.ReadResponse(220)
				require.NoError(t, err)
				_, err = io.WriteString(c, "invalid handshake")
				require.NoError(t, err)
				_, _, err = client.Text.ReadResponse(550)
				require.NoError(t, err)
				require.NoError(t, client.Reset())
				require.NoError(t, client.Quit())
			case "short-implicit", "short-starttls":
				require.True(t, c.(*tls.Conn).ConnectionState().HandshakeComplete)
				_, err := io.WriteString(client.Text.W, "BDAT 21 LAST\r\nbody")
				require.NoError(t, err)
				require.NoError(t, client.Text.W.Flush())
				require.NoError(t, c.(*tls.Conn).CloseWrite())
				_, _, err = client.Text.ReadResponse(451)
				require.NoError(t, err)
			case "reuse":
				for i := range 24 {
					require.NoError(t, client.Reset())
					envelope()
					chunk("Subject: next\r\n\r\ncomplete", " LAST")
					require.Equal(t, int32(i+1), created.Load())
					envelope()
					chunk("Subject: uncommitted\r\n\r\npartial", "")
				}
				require.NoError(t, client.Quit())
			case "rset", "rset-zero":
				require.NoError(t, client.Reset())
				require.NoError(t, client.Quit())
			case "starttls":
				require.NoError(t, client.StartTLS(tlsCfg))
				require.NoError(t, client.Quit())
			case "disconnect":
				require.NoError(t, client.Close())
			case "implicit":
				_, secure := client.TLSConnectionState()
				require.True(t, secure)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			if mode == "implicit" {
				cancel()
			}
			defer cancel()
			joined := make(chan error, 1)
			go func() { joined <- server.Shutdown(ctx) }()
			select {
			case err := <-joined:
				if mode == "implicit" {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, err, server.Shutdown(t.Context()))
			case <-time.After(5 * time.Second):
				t.Fatal("session did not drain")
			}
			require.NoError(t, <-serve)
			require.Empty(t, server.active)
			require.True(t, server.logs.Stopped())
			require.True(t, server.data.Stopped())
			switch mode {
			case "reuse":
				require.Equal(t, int32(24), created.Load())
			case "last", "last-empty":
				require.Equal(t, int32(1), created.Load())
			default:
				require.Zero(t, created.Load())
			}
		})
	}
}

type blockedLog struct {
	slog.Handler
	release chan struct{}
	count   int
}

func (l *blockedLog) Handle(context.Context, slog.Record) error {
	l.count++
	<-l.release
	return nil
}

func TestDetachedCallbackDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var created atomic.Int32
		cfg := testReceiver(&created)
		logger := &blockedLog{Handler: slog.Default().Handler(), release: make(chan struct{})}
		cfg.Logger = slog.New(logger)
		srv := NewServer(cfg)
		sess, err := srv.NewSession(nil)
		require.NoError(t, err)
		require.NoError(t, sess.Rcpt("00000000-0000-0000-0000-000000000000@localhost", nil))
		const msg = "Subject: partial\r\n\r\nbody"
		require.ErrorContains(t, sess.Data(io.MultiReader(strings.NewReader(msg), iotest.ErrReader(io.ErrUnexpectedEOF))), "451")
		r, w := io.Pipe()
		defer r.Close()
		callback := make(chan error, 1)
		go func() { callback <- sess.Data(r) }()
		_, err = io.WriteString(w, msg)
		require.NoError(t, err)
		require.NoError(t, sess.Logout())
		go srv.srv.ErrorLog.Println("in-flight")
		synctest.Wait()
		done := make(chan error, 1)
		go func() { done <- srv.Shutdown(t.Context()) }()
		pending := func() {
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("premature completion")
			default:
			}
		}
		pending()
		require.True(t, srv.data.Stopped())
		require.False(t, srv.logs.Stopped())
		require.NoError(t, w.CloseWithError(io.ErrUnexpectedEOF))
		require.ErrorContains(t, <-callback, "451")
		pending()
		require.True(t, srv.logs.Stopped())
		close(logger.release)
		require.NoError(t, <-done)
		srv.srv.ErrorLog.Printf("late")
		require.Error(t, sess.Data(strings.NewReader(msg)))
		require.Equal(t, 1, logger.count)
		require.Zero(t, created.Load())
	})
}

type panicSink struct {
	slog.Handler
	entered chan struct{}
	release chan struct{}
	count   atomic.Int32
}

func (l *panicSink) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelError && l.count.Add(1) == 1 {
		close(l.entered)
		<-l.release
	}
	return nil
}

func TestChunkPanicWaitsForReporter(t *testing.T) {
	sink := &panicSink{Handler: slog.Default().Handler(), entered: make(chan struct{}), release: make(chan struct{})}
	cfg := testReceiver(new(atomic.Int32))
	cfg.Logger = slog.New(sink)
	cfg.CreateAlertFunc = func(context.Context, *alert.Alert) error { panic("synthetic failure") }
	server := NewServer(cfg)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	serve := make(chan error, 1)
	go func() { serve <- server.ServeSMTP(l) }()
	defer func() { _ = server.Shutdown(t.Context()) }()
	release := sync.OnceFunc(func() { close(sink.release) })
	defer release()
	c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	client, err := smtp.NewClient(c, "localhost")
	require.NoError(t, err)
	require.NoError(t, client.Mail("test@localhost"))
	require.NoError(t, client.Rcpt("00000000-0000-0000-0000-000000000000@localhost"))
	const body = "Subject: test\r\n\r\nbody"
	_, err = fmt.Fprintf(client.Text.W, "BDAT %d LAST\r\n%s", len(body), body)
	require.NoError(t, err)
	require.NoError(t, client.Text.W.Flush())
	select {
	case <-sink.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("missing panic report")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	joined := make(chan error, 1)
	go func() { joined <- server.Shutdown(ctx) }()
	select {
	case err := <-serve:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not stop")
	}
	_, err = client.Text.ReadLine()
	require.ErrorIs(t, err, io.EOF)
	select {
	case <-joined:
		t.Fatal("shutdown passed panic report")
	default:
	}
	release()
	select {
	case err := <-joined:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("panic report was not joined")
	}
	require.Equal(t, int32(1), sink.count.Load())
}
