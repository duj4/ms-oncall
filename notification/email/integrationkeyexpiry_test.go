package email

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/config"
	"github.com/target/goalert/notification/nfydest"
	"github.com/target/goalert/notification/nfymsg"
)

type expirySMTPMessage struct {
	from, to, body string
}

func expirySMTPFixture(t *testing.T, scenario string) (string, <-chan expirySMTPMessage, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	messages := make(chan expirySMTPMessage, 1)
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		done <- func() error {
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return err
			}
			reader := textproto.NewReader(bufio.NewReader(conn))
			send := func(line string) error {
				_, err := fmt.Fprintf(conn, "%s\r\n", line)
				return err
			}
			if err := send("220 fixture ESMTP"); err != nil {
				return err
			}
			var msg expirySMTPMessage
			for {
				line, err := reader.ReadLine()
				if err != nil {
					return err
				}
				switch {
				case strings.HasPrefix(line, "EHLO "):
					err = send("250 fixture")
				case strings.HasPrefix(line, "MAIL FROM:"):
					msg.from = line
					err = send("250 accepted")
				case strings.HasPrefix(line, "RCPT TO:"):
					msg.to = line
					switch scenario {
					case "temporary":
						return send("451 fixture temporary rejection")
					case "permanent":
						return send("550 fixture permanent rejection")
					default:
						err = send("250 accepted")
					}
				case line == "DATA":
					if err = send("354 end with dot"); err != nil {
						return err
					}
					body, readErr := reader.ReadDotBytes()
					if readErr != nil {
						return readErr
					}
					msg.body = string(body)
					messages <- msg
					if scenario == "uncertain" {
						return nil
					}
					err = send("250 received")
				case line == "QUIT":
					if scenario == "quit_failure" {
						return send("421 fixture QUIT failure")
					}
					return send("221 bye")
				default:
					return errors.New("unexpected SMTP fixture command")
				}
				if err != nil {
					return err
				}
			}
		}()
	}()
	return listener.Addr().String(), messages, done
}

func TestIntegrationKeyExpirySMTP(t *testing.T) { testKeyExpirySMTP(t, false) }

func TestPersonalKeyExpirySMTP(t *testing.T) { testKeyExpirySMTP(t, true) }

func testKeyExpirySMTP(t *testing.T, personal bool) {
	t.Helper()
	for _, test := range []struct {
		scenario string
		err      error
	}{
		{"accepted", nil}, {"quit_failure", nil}, {"uncertain", nfymsg.ExpirySMTPUncertain},
		{"temporary", nfymsg.ExpirySMTPTemporary}, {"permanent", nfymsg.ExpirySMTPPermanent},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			addr, messages, done := expirySMTPFixture(t, test.scenario)
			var cfg config.Config
			cfg.SMTP.Enable = true
			cfg.SMTP.Address = addr
			cfg.SMTP.DisableTLS = true
			cfg.SMTP.From = "sender@example.test"
			cfg.General.PublicURL = "https://synthetic-user:synthetic-value@goalert.example.test/base?remove=this#fragment"
			require.True(t, ExpirySMTPReady(cfg))
			ctx, cancel := context.WithTimeout(cfg.Context(t.Context()), 5*time.Second)
			defer cancel()
			base := nfymsg.Base{ID: "reminder", Dest: NewEmailDest("team@example.test")}
			expiration := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
			var msg nfymsg.Message = nfymsg.IntegrationKeyExpiry{
				Base:             base,
				OrganizationName: "Synthetic Org", ServiceName: "Synthetic Service", IntegrationName: "Synthetic Integration",
				ExpiresAt: expiration, Remaining: 14 * time.Hour,
				ManagementPath: "/services/sample/integration-keys",
			}
			if personal {
				msg = nfymsg.PersonalKeyExpiry{Base: base, ExpiresAt: expiration, Stage: 7}
			}
			reg := nfydest.NewRegistry()
			reg.RegisterProvider(ctx, NewSender(ctx))
			_, err := reg.SendMessage(ctx, msg)
			if test.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, test.err)
			}
			require.NoError(t, <-done)
			if test.scenario == "temporary" || test.scenario == "permanent" {
				return
			}
			captured := <-messages
			require.Equal(t, "MAIL FROM:<sender@example.test>", captured.from)
			require.Equal(t, "RCPT TO:<team@example.test>", captured.to)
			message, err := mail.ReadMessage(strings.NewReader(captured.body))
			require.NoError(t, err)
			recipients, err := message.Header.AddressList("To")
			require.NoError(t, err)
			require.Len(t, recipients, 1)
			require.Equal(t, "team@example.test", recipients[0].Address)
			require.Empty(t, message.Header.Get("Cc"))
			body, err := io.ReadAll(message.Body)
			require.NoError(t, err)
			common := []string{"text/plain", "text/html", "replacement", "goalert.example.test/base"}
			forbidden := []string{"synthetic-user", "synthetic-value", "remove=this", "#fragment"}
			if personal {
				require.Equal(t, "Personal GraphQL API key expiry reminder", message.Header.Get("Subject"))
				common = append(common, "goalert.example.test/base/profile", "2027-01-01T00:00:00Z", "7-day reminder")
				forbidden = append(forbidden, "Synthetic Org", "Synthetic Integration", "/services/", "msopk1_", "token_digest")
			} else {
				require.Equal(t, "Integration key expiry reminder", message.Header.Get("Subject"))
				common = append(common, "Synthetic Org", "Synthetic Integration")
			}
			for _, part := range common {
				require.Contains(t, string(body), part)
			}
			for _, part := range forbidden {
				require.NotContains(t, string(body), part)
			}
		})
	}
}

func TestExpirySMTPReady(t *testing.T) {
	var cfg config.Config
	cfg.SMTP.Enable = true
	cfg.SMTP.From = "Relay <sender@example.test>"
	for _, host := range []string{"relay", "relay.example.test.", "relay:587", "127.0.0.1", "::1", "[::1]:465"} {
		cfg.SMTP.Address = host
		require.True(t, ExpirySMTPReady(cfg), host)
	}
	for _, host := range []string{"", "relay:0", "relay:65536", "relay:invalid", "bad..example.test", "bad!host", "[bad!host]:465", "relay/path", "[::1]", "relay\r\n"} {
		cfg.SMTP.Address = host
		require.False(t, ExpirySMTPReady(cfg), host)
	}
}

func TestVerificationWithEmptyExpiryPolicy(t *testing.T) {
	addr, messages, done := expirySMTPFixture(t, "accepted")
	var cfg config.Config
	cfg.SMTP.Enable = true
	cfg.SMTP.Address = addr
	cfg.SMTP.DisableTLS = true
	cfg.SMTP.From = "sender@example.test"
	cfg.General.PublicURL = "https://goalert.example.test"
	ctx, cancel := context.WithTimeout(cfg.Context(t.Context()), 5*time.Second)
	defer cancel()
	reg := nfydest.NewRegistry()
	reg.RegisterProvider(ctx, NewSender(ctx))
	_, err := reg.SendMessage(ctx, nfymsg.Verification{
		Base: nfymsg.Base{ID: "synthetic-verification", Dest: NewEmailDest("team@unapproved.test")}, Code: "123456",
	})
	require.NoError(t, err)
	require.NoError(t, <-done)
	msg := <-messages
	require.Equal(t, "RCPT TO:<team@unapproved.test>", msg.to)
	require.Contains(t, msg.body, "123456")
}
