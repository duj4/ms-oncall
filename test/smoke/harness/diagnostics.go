package harness

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sirupsen/logrus"
	"github.com/target/goalert/deletionsafety"
)

// Capture the lifecycle phase at emission. The pipe reader may see the event
// much later, particularly during concurrent shutdown.
const (
	starting uint32 = iota
	running
	checking
	stopping
	releasing
)

type backendEvent struct {
	phase, site, class string
	done               bool
}

type eventKey struct{}

// Observe the original slog source before conversion to Logrus fields.
// Neither the record nor its context is retained by the pipe reader.
type backendHandler struct {
	slog.Handler
	cacheTick chan struct{}
}

func (h *backendHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &backendHandler{Handler: h.Handler.WithAttrs(attrs), cacheTick: h.cacheTick}
}

func (h *backendHandler) WithGroup(group string) slog.Handler {
	return &backendHandler{Handler: h.Handler.WithGroup(group), cacheTick: h.cacheTick}
}

func (h *backendHandler) Handle(ctx context.Context, rec slog.Record) error {
	if rec.Level == slog.LevelDebug && strings.HasSuffix(rec.Message, ": Ran query and cached result") {
		// RiverUI v0.16 emits this only after the job count transaction
		// returns successfully. An unbuffered signal excludes stale ticks.
		frame, _ := runtime.CallersFrames([]uintptr{rec.PC}).Next()
		if strings.HasPrefix(frame.Function, "riverqueue.com/riverui/internal/querycacher.") {
			select {
			case h.cacheTick <- struct{}{}:
			default:
			}
		}
	}
	if rec.Level >= slog.LevelError {
		frame, _ := runtime.CallersFrames([]uintptr{rec.PC}).Next()
		ev := backendEvent{class: "unknown", done: ctx.Err() != nil}
		for _, prefix := range []string{"github.com/riverqueue/river/", "riverqueue.com/riverui/", "github.com/target/goalert/"} {
			if strings.HasPrefix(frame.Function, prefix) {
				ev.site = fmt.Sprintf("%s:%d", filepath.Base(frame.File), frame.Line)
				break
			}
		}
		rec.Attrs(func(a slog.Attr) bool {
			if a.Key == "err" || a.Key == "error" {
				if err, ok := a.Value.Any().(error); ok {
					ev.class = backendClass(err)
				} else if a.Value.Kind() == slog.KindString {
					ev.class = "text-only"
				}
			}
			return true
		})
		ctx = context.WithValue(ctx, eventKey{}, ev)
	}
	return h.Handler.Handle(ctx, rec)
}

type backendObserver struct {
	h        *Harness
	sequence atomic.Uint64
}

func (*backendObserver) Levels() []logrus.Level {
	return []logrus.Level{logrus.ErrorLevel, logrus.FatalLevel, logrus.PanicLevel}
}

func (o *backendObserver) Fire(entry *logrus.Entry) error {
	phase := [...]string{"startup", "business", "notification-check", "shutdown", "release"}[o.h.phase.Load()]
	id := o.sequence.Add(1)
	entry.Data["HarnessEvent"] = id
	var ev backendEvent
	if entry.Context != nil {
		ev, _ = entry.Context.Value(eventKey{}).(backendEvent)
	}
	if ev.site == "" {
		ev.site = backendSite()
	}
	if ev.class == "" || ev.class == "unknown" {
		err, _ := entry.Data[logrus.ErrorKey].(error)
		ev.class = backendClass(err)
	}
	ev.phase = phase
	// Never call the diagnostic sink, testing.T or a second logger from
	// Fire. Only publish safe metadata for the existing pipe consumer.
	o.h.backendEvents.Store(id, ev)
	return nil
}

// Only use the compiled call site. A caller-provided Source, stack, message,
// request ID, SQL text or error string may contain private data.
func backendSite() string {
	var stack [48]uintptr
	n := runtime.Callers(2, stack[:])
	frames := runtime.CallersFrames(stack[:n])
	for {
		frame, more := frames.Next()
		const module = "github.com/target/goalert/"
		name, local := strings.CutPrefix(frame.Function, module)
		if local && !strings.HasPrefix(name, "util/log.") && !strings.HasPrefix(name, "test/smoke/harness.") {
			return fmt.Sprintf("%s:%d", filepath.Base(frame.File), frame.Line)
		}
		if !more {
			return "unknown"
		}
	}
}

// Keep the synchronous hook bounded. Don't run arbitrary Error, Is, As or
// Unwrap methods. Follow only the standard and pgx single-cause wrappers.
func backendClass(err error) string {
	for depth := 0; err != nil && depth < 12; depth++ {
		switch err {
		case sql.ErrNoRows:
			return "no-rows"
		case sql.ErrTxDone, pgx.ErrTxClosed:
			return "transaction-closed"
		case pgx.ErrTxCommitRollback:
			return "commit-rollback"
		case context.Canceled:
			return "canceled"
		case context.DeadlineExceeded:
			return "deadline"
		case io.ErrUnexpectedEOF:
			return "truncated"
		case io.EOF:
			return "eof"
		case net.ErrClosed:
			return "connection-closed"
		}
		switch v := err.(type) {
		case *pgconn.PgError:
			if v != nil {
				return safeDBError(v)
			}
		case *deletionsafety.DeletionSafetyError:
			return "deletion-safety"
		}
		typ := reflect.TypeOf(err)
		if typ.Kind() == reflect.Pointer && !reflect.ValueOf(err).IsNil() {
			switch typ.Elem().PkgPath() {
			case "fmt", "github.com/jackc/pgx/v5/pgconn":
				if wrapper, ok := err.(interface{ Unwrap() error }); ok {
					err = wrapper.Unwrap()
					continue
				}
			}
		}
		if _, ok := err.(net.Error); ok {
			return "network"
		}
		break
	}
	return "unknown"
}
