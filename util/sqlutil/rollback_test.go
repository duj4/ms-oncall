package sqlutil

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/util/log"
)

type rollbackResult struct{ err error }

func (r rollbackResult) Rollback(context.Context) error { return r.err }

func TestRollbackFailuresRemainVisible(t *testing.T) {
	var out bytes.Buffer
	l := log.NewLogger()
	l.SetOutput(&out)
	ctx, cancel := context.WithCancel(l.BackgroundContext())
	cancel()
	RollbackContext(ctx, "test", rollbackResult{pgx.ErrTxClosed})
	require.Empty(t, out.String())
	for _, err := range []error{context.Canceled, context.DeadlineExceeded, errors.Join(pgx.ErrTxClosed, context.Canceled, &pgconn.PgError{Code: "55P03"})} {
		out.Reset()
		RollbackContext(ctx, "test", rollbackResult{err})
		require.Contains(t, out.String(), "tx rollback")
		if errors.Is(err, pgx.ErrTxClosed) {
			require.Contains(t, out.String(), "55P03")
		}
	}
}
