package sqlutil

import (
	"context"
	"errors"
	"fmt"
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
