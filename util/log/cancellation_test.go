package log

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestCancellationDoesNotHideApplicationErrors(t *testing.T) {
	fault := &pgconn.PgError{Code: "55P03", Message: "lock timeout"}
	for _, tc := range []struct {
		name   string
		cancel bool
		err    error
	}{
		{"active", false, context.Canceled},
		{"unattributed", true, context.Canceled},
		{"cli", false, errors.Join(fmt.Errorf("run app: %w", context.Canceled), fmt.Errorf("shut down app: %w", fault))},
		{"deadline", true, errors.Join(context.Canceled, context.DeadlineExceeded)},
		{"engine", true, fmt.Errorf("module: %w", errors.Join(fault, context.Canceled))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			logger := NewLogger()
			logger.EnableJSON()
			logger.SetOutput(&b)
			ctx, cancel := context.WithCancel(logger.BackgroundContext())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			Log(ctx, tc.err)
			var record struct{ Level, Error string }
			require.NoError(t, json.Unmarshal(b.Bytes(), &record))
			require.Equal(t, "error", record.Level)
			require.Equal(t, tc.err.Error(), record.Error)
		})
	}
}
