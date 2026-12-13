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

type foreignBegin struct{ cause error }

func (e foreignBegin) Error() string  { return "error beginning transaction: " + e.cause.Error() }
func (e foreignBegin) Unwrap() error  { return e.cause }
func (foreignBegin) SQLState() string { return "55P03" }

func TestReadClassification(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	ctx := UIRun(parent)
	active := readError(ctx, context.Canceled, readCount)
	cancel()
	fault := &pgconn.PgError{Code: "55P03"}
	deadline, finish := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer finish()
	for _, tc := range []struct {
		name  string
		stage readStage
		want  string
	}{
		{"count", readCount, "INFO"}, {"begin", readBegin, "INFO"},
		{"live", readCount, "ERROR"}, {"late", readCount, "ERROR"},
		{"different-owner", readCount, "ERROR"}, {"unattributed", readCount, "ERROR"},
		{"deadline", readCount, "ERROR"}, {"deadline-error", readCount, "ERROR"},
		{"sqlstate", readCount, "ERROR"}, {"outer-error", readCount, "ERROR"},
		{"joined-one", readCount, "ERROR"}, {"joined-many", readCount, "ERROR"},
		{"sibling", readCount, "ERROR"}, {"grouped-sibling", readCount, "ERROR"},
		{"text", readCount, "ERROR"}, {"commit-unknown", readCommit, "ERROR"},
		{"foreign-wrapper", readBegin, "ERROR"}, {"forged-sqlstate", readBegin, "ERROR"},
		{"begin-joined", readBegin, "ERROR"}, {"bound", readCount, "ERROR"},
		{"group-before", readCount, "ERROR"}, {"group-after", readCount, "ERROR"},
		{"wrong-key", readCount, "ERROR"}, {"wrong-message", readCount, "ERROR"},
		{"retired", readCount, "ERROR"}, {"next-operation", readCount, "ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			base := slog.New(Handler{Handler: slog.NewJSONHandler(&b, nil)})
			logger := base
			run := UIRun(parent)
			if tc.name == "live" {
				run = UIRun(t.Context())
			}
			if tc.name == "deadline" {
				run = UIRun(deadline)
			}
			op, stop := context.WithTimeout(run, time.Minute)
			defer stop()
			read := readError(op, context.Canceled, tc.stage)
			require.ErrorIs(t, read, context.Canceled)
			valid := read
			if tc.stage == readBegin {
				valid = fmt.Errorf("error beginning transaction: %w", read)
			}
			if tc.stage == readCommit {
				valid = fmt.Errorf("error committing transaction: %w", read)
			}
			if tc.name != "live" && tc.name != "deadline" && tc.stage != readCommit {
				require.IsType(t, &canceledRead{}, read)
				require.Same(t, read, owner(run).read.Load())
			}
			message, key, report := queryFailed, "err", run
			var value any = valid
			var extra []any
			switch tc.name {
			case "late":
				value = active
			case "different-owner":
				report = UIRun(parent)
			case "unattributed":
				value = context.Canceled
			case "deadline-error":
				value = readError(op, context.DeadlineExceeded, readCount)
			case "sqlstate":
				value = readError(op, fault, readCount)
			case "outer-error":
				value = fmt.Errorf("failed: %w", read)
			case "joined-one":
				value = errors.Join(read)
			case "joined-many":
				value = errors.Join(read, fault)
			case "sibling":
				extra = []any{"error", fault}
			case "grouped-sibling":
				extra = []any{slog.Group("other", "err", fault)}
			case "text":
				value = read.Error()
			case "foreign-wrapper":
				value = fmt.Errorf("other failure: %w", read)
			case "forged-sqlstate":
				value = foreignBegin{read}
			case "begin-joined":
				value = errors.Join(valid, fault)
			case "bound":
				logger = base.With("error", fault)
			case "group-before":
				logger = base.WithGroup("outer").With("error", fault)
			case "group-after":
				logger = base.With("error", fault).WithGroup("inner")
			case "wrong-key":
				key = "error"
			case "wrong-message":
				message = "unrelated query"
			case "retired":
				Retire(run)
			case "next-operation":
				_ = readError(op, context.Canceled, readCount)
			}
			logger.ErrorContext(report, message, append([]any{key, value}, extra...)...)
			assertRecord(t, &b, tc.want)
			base.ErrorContext(report, queryFailed, "err", valid)
			assertRecord(t, &b, "ERROR")
			require.Nil(t, owner(report).read.Load())
		})
	}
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
	logger := slog.New(Handler{Handler: slog.NewJSONHandler(&b, nil)})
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

func TestMismatchedOperationConsumesObservation(t *testing.T) {
	for _, name := range []string{"wrong-key", "extra", "bound", "group", "wrong-level", "wrong-message", "disabled", "new-begin", "new-commit", "retired"} {
		t.Run(name, func(t *testing.T) {
			parent, cancel := context.WithCancel(t.Context())
			ctx, _ := EngineRun(parent)
			cancel()
			g := owner(ctx)
			g.observe(ctx, begin, context.Canceled)
			_, present := g.pending.Load(ctx)
			require.True(t, present)
			var b bytes.Buffer
			base := slog.New(Handler{Handler: slog.NewJSONHandler(&b, nil)})
			val := context.Canceled.Error()
			level := "ERROR"
			switch name {
			case "wrong-key":
				base.ErrorContext(ctx, begin, "err", val)
			case "extra":
				base.ErrorContext(ctx, begin, "error", val, "fault", errors.New("write failed"))
			case "bound":
				base.With("error", "other").ErrorContext(ctx, begin, "error", val)
			case "group":
				base.WithGroup("nested").ErrorContext(ctx, begin, "error", val)
			case "wrong-level":
				base.WarnContext(ctx, begin, "error", val)
				level = "WARN"
			case "wrong-message":
				base.ErrorContext(ctx, commit, "error", val)
			case "disabled":
				slog.New(Handler{Handler: slog.DiscardHandler}).ErrorContext(ctx, begin, "error", val)
				level = ""
			case "new-begin":
				g.observe(ctx, begin, nil)
				level = ""
			case "new-commit":
				g.observe(ctx, commit, context.Canceled)
				level = ""
			case "retired":
				Retire(ctx)
				level = ""
			}
			if level != "" {
				assertRecord(t, &b, level)
			}
			_, present = g.pending.Load(ctx)
			require.False(t, present)
			base.ErrorContext(ctx, begin, "error", val)
			assertRecord(t, &b, "ERROR")
			if name != "retired" {
				g.observe(ctx, begin, context.Canceled)
				base.ErrorContext(ctx, begin, "error", val)
				assertRecord(t, &b, "INFO")
			}
		})
	}
}
