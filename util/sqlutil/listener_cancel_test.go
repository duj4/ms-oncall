package sqlutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestListenerCancellation(t *testing.T) {
	l := &Listener{handlers: map[string]struct{}{"updates": {}}}
	wait := func(err error) error { return fmt.Errorf("waiting for notification: %w", err) }
	ctx, cancel := context.WithCancel(t.Context())
	require.False(t, l.canceledListen(ctx, wait(context.Canceled)))
	cancel()
	require.True(t, l.canceledListen(ctx, wait(context.Canceled)))
	deadline, finish := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer finish()
	require.False(t, l.canceledListen(deadline, wait(context.Canceled)))
	for _, err := range []error{
		context.Canceled, fmt.Errorf("listen %q: %w", "updates", context.Canceled), wait(errors.New("context canceled")),
		fmt.Errorf("another error: %w", context.Canceled), wait(context.DeadlineExceeded),
		wait(errors.Join(context.Canceled)), wait(errors.Join(context.Canceled, &pgconn.PgError{Code: "55P03"})),
		errors.Join(wait(context.Canceled), context.DeadlineExceeded),
	} {
		require.False(t, l.canceledListen(ctx, err))
	}
}

type falseWait struct{ err error }

func (w falseWait) Error() string   { return "waiting for notification: " + w.err.Error() }
func (w falseWait) Unwrap() error   { return w.err }
func (falseWait) SQLState() string  { return "55P03" }
func (falseWait) SafeToRetry() bool { return true }
func (falseWait) Timeout() bool     { return true }

func TestListenerConnectionFailures(t *testing.T) {
	var l Listener
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	stopped := fmt.Errorf("connect: %w", errConnectStopped)
	require.True(t, l.canceledListen(ctx, stopped))
	require.False(t, l.canceledListen(t.Context(), stopped))
	require.False(t, l.canceledListen(ctx, falseWait{context.Canceled}))
	require.False(t, CanceledBeforeSend(falseWait{context.Canceled}))
	// Let pgx construct its own ConnectError and joined causes. The dialer
	// is entirely local to this test and never opens a socket.
	for _, fault := range []error{context.Canceled, errors.Join(context.Canceled, &pgconn.PgError{Code: "55P03"}), context.DeadlineExceeded} {
		cfg, err := pgconn.ParseConfig("host=127.0.0.1 sslmode=disable")
		require.NoError(t, err)
		cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) { return nil, fault }
		_, err = pgconn.ConnectConfig(t.Context(), cfg)
		var connect *pgconn.ConnectError
		require.ErrorAs(t, err, &connect)
		var many interface{ Unwrap() []error }
		require.ErrorAs(t, connect, &many)
		require.NotEmpty(t, many.Unwrap())
		require.ErrorIs(t, connect, fault)
		require.False(t, l.canceledListen(ctx, fmt.Errorf("connect: %w", connect)))
		require.False(t, CanceledBeforeSend(connect))
	}
}
