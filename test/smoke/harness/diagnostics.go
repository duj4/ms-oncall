package harness

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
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
	err, _ := entry.Data[logrus.ErrorKey].(error)
	o.h.backendDiagnostic(false, "Backend event=%d phase=%s site=%s class=%s", id, phase, backendSite(), backendClass(err))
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

func backendClass(err error) string {
	var db *pgconn.PgError
	var deletion *deletionsafety.DeletionSafetyError
	var network net.Error
	switch {
	case errors.As(err, &db):
		return safeDBError(db)
	case errors.As(err, &deletion):
		return "deletion-safety"
	case errors.Is(err, sql.ErrNoRows):
		return "no-rows"
	case errors.Is(err, sql.ErrTxDone), errors.Is(err, pgx.ErrTxClosed):
		return "transaction-closed"
	case errors.Is(err, pgx.ErrTxCommitRollback):
		return "commit-rollback"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, net.ErrClosed):
		return "connection-closed"
	case errors.As(err, &network):
		return "network"
	}
	return "unknown"
}
