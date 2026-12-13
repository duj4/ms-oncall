package harness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sirupsen/logrus"
	"github.com/target/goalert/deletionsafety"
	"github.com/vektah/gqlparser/v2/gqlerror"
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
	phase, site, class, level string
	generation, id            uint64
	digest                    [sha256.Size]byte
	done                      bool
	ambiguous, joinedPostgres bool
}

type eventKey struct{}

// Observe the original slog source before conversion to Logrus fields.
// Neither the record nor its context is retained by the pipe reader.
type backendHandler struct {
	slog.Handler
	cacheTick chan struct{}
	cause     backendEvent
}

func (h *backendHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := *h
	for _, a := range attrs {
		next.cause.observeAttr(a)
	}
	next.Handler = h.Handler.WithAttrs(attrs)
	return &next
}

func (h *backendHandler) WithGroup(group string) slog.Handler {
	next := *h
	next.Handler = h.Handler.WithGroup(group)
	return &next
}

func (ev *backendEvent) observeAttr(a slog.Attr) bool {
	if a.Value.Kind() == slog.KindGroup {
		for _, child := range a.Value.Group() {
			ev.observeAttr(child)
		}
	} else if a.Key == "err" || a.Key == "error" {
		ev.ambiguous = ev.ambiguous || ev.class != ""
		if err, ok := a.Value.Any().(error); ok {
			ev.ambiguous = ev.ambiguous || !singleCause(err)
			ev.class = backendClass(err)
		} else if a.Value.Kind() == slog.KindString {
			ev.class = "text-only"
		} else {
			ev.class = "unknown"
		}
	}
	return true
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
		ev := h.cause
		ev.done = ctx.Err() != nil
		for _, prefix := range []string{"github.com/riverqueue/river/", "riverqueue.com/riverui/", "github.com/target/goalert/"} {
			if strings.HasPrefix(frame.Function, prefix) {
				ev.site = fmt.Sprintf("%s:%d", filepath.Base(frame.File), frame.Line)
				break
			}
		}
		rec.Attrs(ev.observeAttr)
		ctx = context.WithValue(ctx, eventKey{}, ev)
	}
	return h.Handler.Handle(ctx, rec)
}

type backendObserver struct {
	h *Harness
}

func (*backendObserver) Levels() []logrus.Level {
	return []logrus.Level{logrus.ErrorLevel, logrus.FatalLevel, logrus.PanicLevel}
}

func (o *backendObserver) Fire(entry *logrus.Entry) error {
	phase := o.h.eventPhase()
	id := o.h.sequence.Add(1)
	entry.Data["HarnessEvent"] = id
	var ev backendEvent
	if entry.Context != nil {
		ev, _ = entry.Context.Value(eventKey{}).(backendEvent)
	}
	if ev.site == "" {
		ev.site = backendSite()
	}
	err, _ := entry.Data[logrus.ErrorKey].(error)
	if err != nil {
		ev.joinedPostgres = !ev.ambiguous && operationAndPostgres(err)
		ev.ambiguous = ev.ambiguous || !singleCause(err)
	}
	if _, more := entry.Data["err"]; more && entry.Data[logrus.ErrorKey] != nil {
		ev.ambiguous = true
		ev.joinedPostgres = false
	}
	if ev.class == "" || ev.class == "unknown" {
		ev.class = backendClass(err)
	}
	ev.phase, ev.level, ev.id, ev.generation = phase, entry.Level.String(), id, o.h.generation.Load()
	entry.Data["HarnessGeneration"] = ev.generation
	entry.Data["HarnessPhase"] = phase
	ctx := entry.Context
	if ctx == nil {
		ctx = context.Background()
	}
	entry.Context = context.WithValue(ctx, originKey{}, logOrigin{id, entry.Message, maps.Clone(entry.Data)})
	// Never call the diagnostic sink, testing.T or a second logger from
	// Fire. Only publish safe metadata for the existing pipe consumer.
	o.h.backendEvents.Store(id, ev)
	return nil
}

type originKey struct{}

// Kept on this entry only, never sent to the reader. Catch field replacement
// by a later hook. Hooks must treat nested values as immutable.
type logOrigin struct {
	id      uint64
	message string
	fields  logrus.Fields
}

func sameField(a, b any) bool {
	if reflect.ValueOf(a).Comparable() && reflect.ValueOf(b).Comparable() {
		return a == b
	}
	return reflect.DeepEqual(a, b)
}

func (h *Harness) observe(logger *logrus.Logger) {
	h.observed = true
	logger.AddHook(&backendObserver{h: h})
	logger.SetFormatter(&observedJSON{h: h})
}

type observedJSON struct {
	h         *Harness
	formatter logrus.JSONFormatter
}

// Digest exactly what Logrus serialized, including structured error data
// and correlation fields. Do not format errors a second time in the hook.
func (f *observedJSON) Format(entry *logrus.Entry) ([]byte, error) {
	raw, err := f.formatter.Format(entry)
	if err != nil || entry.Level > logrus.ErrorLevel {
		return raw, err
	}
	id, _ := entry.Data["HarnessEvent"].(uint64)
	v, ok := f.h.backendEvents.Load(id)
	if !ok || entry.Context == nil {
		return raw, nil
	}
	origin, _ := entry.Context.Value(originKey{}).(logOrigin)
	ev := v.(backendEvent)
	if id != origin.id || origin.message != entry.Message || entry.Level.String() != ev.level ||
		!maps.EqualFunc(origin.fields, entry.Data, sameField) ||
		entry.Data["HarnessGeneration"] != ev.generation || entry.Data["HarnessPhase"] != ev.phase {
		return raw, nil
	}
	ev.digest = sha256.Sum256(bytes.TrimSpace(raw))
	f.h.backendEvents.CompareAndSwap(id, v, ev)
	return raw, nil
}

func (h *Harness) eventPhase() string {
	return [...]string{"startup", "business", "notification-check", "shutdown", "release"}[h.phase.Load()]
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

// Only errors.Join itself can provide this shape. Check concrete types
// without calling user-supplied methods. The reader checks the whole text.
func operationAndPostgres(err error) bool {
	if reflect.TypeOf(err) != reflect.TypeOf(errors.Join(errors.New(""))) || reflect.ValueOf(err).IsNil() {
		return false
	}
	causes := err.(interface{ Unwrap() []error }).Unwrap()
	if len(causes) != 2 || reflect.TypeOf(causes[0]) != reflect.TypeOf(errors.New("")) || reflect.ValueOf(causes[0]).IsNil() {
		return false
	}
	pg, ok := causes[1].(*pgconn.PgError)
	return ok && pg != nil && pg.Severity == "ERROR" && len(pg.Code) == 5
}

// A single expectation cannot account for multiple causes. Never invoke
// arbitrary Unwrap methods in the synchronous hook. Opaque wrappers and
// unbounded chains do not qualify for suppression.
func singleCause(err error) bool {
	for range 12 {
		if err == nil {
			return false
		}
		// gqlgen attaches the GraphQL path to the original resolver error.
		// Inspect the cause even when the rendered message is expected.
		if projected, ok := err.(*gqlerror.Error); ok {
			if projected == nil {
				return false
			}
			if projected.Err == nil {
				return true
			}
			err = projected.Err
			continue
		}
		typ := reflect.TypeOf(err)
		if group, multi := err.(interface{ Unwrap() []error }); multi {
			if typ.Kind() != reflect.Pointer || typ.Elem().PkgPath() != "errors" || reflect.ValueOf(err).IsNil() {
				return false
			}
			// errors.Join(err, nil) still has exactly one cause.
			children := group.Unwrap()
			if len(children) != 1 {
				return false
			}
			err = children[0]
			continue
		}
		w, wrapped := err.(interface{ Unwrap() error })
		if !wrapped {
			return true
		}
		if typ.Kind() != reflect.Pointer || reflect.ValueOf(err).IsNil() {
			return false
		}
		switch typ.Elem().PkgPath() {
		case "fmt", "github.com/pkg/errors", "github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgconn":
			err = w.Unwrap()
		default:
			return false
		}
	}
	return false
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
