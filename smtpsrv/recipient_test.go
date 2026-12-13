package smtpsrv

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/emersion/go-smtp"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/util/log"
)

const recipientID = "00000000-0000-0000-0000-000000000001"

func TestServerRecipientLimit(t *testing.T) {
	cfg := testReceiver(new(atomic.Int32))
	cfg.MaxRecipients = -1
	require.PanicsWithError(t, "smtp-max-recipients must not be negative", func() { NewServer(cfg) })
	for _, n := range []int{0, 1, 3} {
		cfg.MaxRecipients = n
		s, err := NewServer(cfg).NewSession(nil)
		require.NoError(t, err)
		for range max(1, n) {
			require.NoError(t, s.Rcpt(recipientID+"@localhost", nil))
		}
		require.ErrorContains(t, s.Rcpt(recipientID+"@localhost", nil), "452")
	}
}

func TestSessionRecipientRejection(t *testing.T) {
	cfg := testReceiver(new(atomic.Int32))
	cfg.MaxRecipients = 2
	cfg.BackgroundContext = func() context.Context { return log.WithLogger(t.Context(), log.NewLogger()) }
	var calls int
	var authErr error
	cfg.AuthorizeFunc = func(ctx context.Context, _ string) (context.Context, error) {
		calls++
		if authErr != nil {
			return nil, authErr
		}
		return permission.ServiceContext(ctx, "svc"), nil
	}
	var created []*alert.Alert
	cfg.CreateAlertFunc = func(_ context.Context, a *alert.Alert) error {
		created = append(created, a)
		return nil
	}
	s := &Session{cfg: cfg}
	require.NoError(t, s.Rcpt(recipientID+"+first@localhost", nil))
	for _, tc := range []struct {
		address string
		authErr error
		code    int
	}{
		{"invalid", nil, 501},
		{"invalid+other@localhost", nil, 501},
		{recipientID + "+other@example.test", nil, 550},
		{recipientID + "@localhost", permission.Unauthorized(), 550},
		{recipientID + "+other@localhost", errors.New("store unavailable"), 451},
	} {
		authErr = tc.authErr
		var reply *smtp.SMTPError
		require.ErrorAs(t, s.Rcpt(tc.address, nil), &reply)
		require.Equal(t, tc.code, reply.Code)
	}
	authErr = nil
	require.NoError(t, s.Rcpt(recipientID+"@localhost", nil))
	require.ErrorContains(t, s.Rcpt(recipientID+"+other@localhost", nil), "452")
	require.Equal(t, 4, calls)
	require.NoError(t, s.Data(strings.NewReader("Subject: test\r\n\r\nbody")))
	require.Len(t, created, 2)
	require.Equal(t, alert.NewUserDedup("first"), created[0].Dedup)
	require.Nil(t, created[1].Dedup)
}

func TestSessionPendingRecipient(t *testing.T) {
	for _, action := range []string{"reset", "logout", "full"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := testReceiver(new(atomic.Int32))
				resume := make(chan struct{})
				cfg.AuthorizeFunc = func(ctx context.Context, id string) (context.Context, error) {
					if id == recipientID {
						<-resume
					}
					return ctx, nil
				}
				s := &Session{cfg: cfg}
				require.NoError(t, s.Mail("sender@localhost", nil))
				done := make(chan error, 1)
				go func() { done <- s.Rcpt(recipientID+"+pending@localhost", nil) }()
				synctest.Wait()
				switch action {
				case "reset":
					s.Reset()
				case "logout":
					require.NoError(t, s.Logout())
				case "full":
					require.NoError(t, s.Rcpt("00000000-0000-0000-0000-000000000002+accepted@localhost", nil))
				}
				close(resume)
				err := <-done
				if action == "full" {
					require.ErrorContains(t, err, "452")
					require.Len(t, s.recipients, 1)
					require.Equal(t, "accepted", s.recipients[0].dedup)
					return
				}
				require.ErrorIs(t, err, smtp.ErrDataReset)
				require.Empty(t, s.from)
				require.Nil(t, s.recipients)
			})
		})
	}
}

func TestSessionDataSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testReceiver(new(atomic.Int32))
		var stored *alert.Alert
		cfg.CreateAlertFunc = func(_ context.Context, a *alert.Alert) error { stored = a; return nil }
		s := &Session{cfg: cfg}
		require.NoError(t, s.Mail("old@localhost", nil))
		require.NoError(t, s.Rcpt(recipientID+"+old@localhost", nil))
		r, w := io.Pipe()
		done := make(chan error, 1)
		go func() { done <- s.Data(r) }()
		synctest.Wait()
		s.Reset()
		require.NoError(t, s.Mail("new@localhost", nil))
		require.NoError(t, s.Rcpt(recipientID+"+new@localhost", nil))
		require.NoError(t, s.Logout())
		_, err := io.WriteString(w, "Subject: test\r\n\r\nbody")
		require.NoError(t, err)
		require.NoError(t, w.Close())
		require.NoError(t, <-done)
		require.NotNil(t, stored)
		require.Equal(t, "From: <old@localhost>\n\nbody", stored.Details)
		require.Equal(t, alert.NewUserDedup("old"), stored.Dedup)
		require.ErrorIs(t, s.Data(r), smtp.ErrDataReset)
	})
}
