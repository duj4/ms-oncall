package riverlife

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/riverqueue/river/rivershared/startstop"
	"github.com/stretchr/testify/require"
)

func TestReadClassification(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	ctx := UIRun(parent)
	active := readError(ctx, context.Canceled, readCount)
	cancel()
	fault := &pgconn.PgError{Code: "55P03"}
	read := readError(ctx, context.Canceled, readCount)
	require.ErrorIs(t, read, context.Canceled)
	deadline, finish := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer finish()
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		err   any
		extra []any
		want  string
	}{
		{"count", ctx, read, nil, "INFO"},
		{"begin", ctx, fmt.Errorf("error beginning transaction: %w", readError(ctx, context.Canceled, readBegin)), nil, "INFO"},
		{"live", UIRun(t.Context()), context.Canceled, nil, "ERROR"},
		{"late", ctx, active, nil, "ERROR"},
		{"different-owner", UIRun(parent), read, nil, "ERROR"},
		{"unattributed", ctx, context.Canceled, nil, "ERROR"},
		{"deadline", UIRun(deadline), context.DeadlineExceeded, nil, "ERROR"},
		{"deadline-error", ctx, readError(ctx, context.DeadlineExceeded, readCount), nil, "ERROR"},
		{"sqlstate", ctx, readError(ctx, fault, readCount), nil, "ERROR"},
		{"outer-error", ctx, fmt.Errorf("failed: %w", read), nil, "ERROR"},
		{"joined-one", ctx, errors.Join(read), nil, "ERROR"},
		{"joined-many", ctx, errors.Join(read, fault), nil, "ERROR"},
		{"sibling", ctx, read, []any{"error", fault}, "ERROR"},
		{"grouped-sibling", ctx, read, []any{slog.Group("other", "err", fault)}, "ERROR"},
		{"text", ctx, "context canceled", nil, "ERROR"},
		{"commit-unknown", ctx, fmt.Errorf("error committing transaction: %w", readError(ctx, context.Canceled, readCommit)), nil, "ERROR"},
		{"foreign-wrapper", ctx, fmt.Errorf("other failure: %w", readError(ctx, context.Canceled, readBegin)), nil, "ERROR"},
		{"begin-joined", ctx, errors.Join(fmt.Errorf("error beginning transaction: %w", readError(ctx, context.Canceled, readBegin)), fault), nil, "ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			log := slog.New(Handler{slog.NewJSONHandler(&b, nil)})
			log.ErrorContext(tc.ctx, "test", append([]any{"err", tc.err}, tc.extra...)...)
			assertRecord(t, &b, tc.want)
		})
	}
	t.Run("bound", func(t *testing.T) {
		var b bytes.Buffer
		log := slog.New(Handler{slog.NewJSONHandler(&b, nil)})
		log.With("error", fault).ErrorContext(ctx, "test", "err", read)
		log.WithGroup("outer").With("error", fault).ErrorContext(ctx, "test", "err", read)
		log.With("error", fault).WithGroup("inner").ErrorContext(ctx, "test", "err", read)
		for range 3 {
			assertRecord(t, &b, "ERROR")
		}
	})
}

func assertRecord(t *testing.T, b *bytes.Buffer, level string) {
	t.Helper()
	var rec struct{ Level string }
	require.NoError(t, json.Unmarshal(b.Next(bytes.IndexByte(b.Bytes(), '\n')+1), &rec))
	require.Equal(t, level, rec.Level)
}

func TestPerOperationCancellation(t *testing.T) {
	ctx, stopping := EngineRun(t.Context())
	fetch, cancel := context.WithCancelCause(ctx)
	cancel(startstop.ErrStop)
	var b bytes.Buffer
	logger := slog.New(Handler{slog.NewJSONHandler(&b, nil)})
	report := func(ctx context.Context, op, level string) {
		t.Helper()
		logger.ErrorContext(ctx, op, "error", context.Canceled.Error())
		assertRecord(t, &b, level)
	}
	g := owner(ctx)
	g.observe(fetch, begin, context.Canceled)
	report(fetch, begin, "ERROR")
	stopping()
	report(fetch, begin, "ERROR")
	op, finish := context.WithTimeout(fetch, time.Minute)
	defer finish()
	sibling, stop := context.WithTimeout(fetch, time.Minute)
	defer stop()
	g.observe(op, begin, context.Canceled)
	report(sibling, begin, "ERROR")
	report(op, begin, "INFO")
	report(op, begin, "ERROR")
	g.observe(op, commit, context.Canceled)
	report(op, commit, "ERROR")
	g.observe(op, begin, context.Canceled)
	report(op, commit, "ERROR")
	for _, err := range []error{errors.Join(context.Canceled), errors.Join(context.Canceled, &pgconn.PgError{Code: "55P03"}), context.DeadlineExceeded} {
		g.observe(op, begin, err)
		report(op, begin, "ERROR")
	}
	g.observe(op, begin, context.Canceled)
	logger.ErrorContext(op, begin, "error", "different")
	assertRecord(t, &b, "ERROR")
	g.observe(op, begin, context.Canceled)
	logger.ErrorContext(op, begin, "error", context.Canceled.Error(), "err", errors.New("write failed"))
	assertRecord(t, &b, "ERROR")
}
