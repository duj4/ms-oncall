package harness

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"

	"github.com/99designs/gqlgen/graphql"
	"github.com/jackc/pgx/v5/pgconn"
	sloglogrus "github.com/samber/slog-logrus/v2"
	"github.com/sirupsen/logrus"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/util/errutil"
	"github.com/target/goalert/util/log"
)

type rewriteHook struct{}

func (rewriteHook) Levels() []logrus.Level { return []logrus.Level{logrus.ErrorLevel} }
func (rewriteHook) Fire(e *logrus.Entry) error {
	e.Data["object"] = "second"
	return nil
}

func TestObserverReconciliation(t *testing.T) {
	const control = "GOALERT_OBSERVER_CHILD"
	mode := os.Getenv(control)
	if mode == "" {
		for mode, diagnostic := range map[string]string{
			"matched": "", "reordered": "", "duplicate": "unknown or repeated backend event", "missing": "expected backend error missing at log drain",
			"unknown": "unknown or repeated backend event", "missing-id": "missing backend event identity",
			"unregistered": "Backend: ERROR", "level": "invalid backend event identity", "association": "mismatched backend event",
			"phase": "phase=shutdown", "generation": "generation=2", "queued": "expected backend error missing at log drain",
			"late": "Backend: ERROR", "undelivered": "undelivered backend error at log drain",
			"later-hook": "mismatched backend event", "single": "", "joined": "Backend: ERROR",
			"wrapped-join": "Backend: ERROR", "multi-wrap": "Backend: ERROR",
			"ignore-join": "Backend: ERROR", "slog-join": "Backend: ERROR",
			"graphql-single": "", "graphql-multi": "Backend: ERROR",
			"pg-pair": "", "pg-extra": "Backend: ERROR", "pg-code": "Backend: ERROR", "pg-text": "Backend: ERROR", "pg-operation": "Backend: ERROR", "pg-ordinary": "Backend: ERROR",
		} {
			t.Run(mode, func(t *testing.T) {
				exit := 1
				if diagnostic == "" {
					exit = 0
					diagnostic = "drain backend logs: COMPLETED"
				}
				runSafeChild(t, control, mode, "^TestObserverReconciliation$", exit, []string{fixtureSecret}, []string{diagnostic})
			})
		}
		return
	}
	h := &Harness{t: t, logsDone: make(chan struct{}), closing: true}
	h.phase.Store(running)
	h.generation.Store(1)
	var pipe bytes.Buffer
	legacy := log.NewLogger()
	logger := legacy.Logrus()
	h.observe(logger)
	logger.SetOutput(&pipe)
	switch mode {
	case "later-hook":
		logger.AddHook(rewriteHook{})
	case "pg-pair", "pg-extra", "pg-code", "pg-text", "pg-operation", "pg-ordinary":
		const label = "synthetic operation"
		if mode == "pg-ordinary" {
			h.ExpectBackendError(fixtureSecret)
		} else {
			h.ExpectJoinedPostgresError(label, "23514", fixtureSecret)
		}
		pg := &pgconn.PgError{Severity: "ERROR", Code: "23514", Message: fixtureSecret}
		err := errors.Join(errors.New(label), pg)
		switch mode {
		case "pg-extra":
			err = errors.Join(errors.New(label), pg, &pgconn.PgError{Code: "55P03"})
		case "pg-code":
			pg.Code = "55P03"
		case "pg-text":
			err = errors.New(err.Error())
		case "pg-operation":
			err = errors.Join(errors.New("other operation"), pg)
		}
		legacy.Error(legacy.BackgroundContext(), err)
		h.watchBackendLogs(&pipe)
		h.closeResources()
		return
	case "graphql-single", "graphql-multi":
		h.ExpectBackendError(productaudit.ErrUnavailable.Error())
		ctx := legacy.BackgroundContext()
		err := productaudit.ErrUnavailable
		if mode == "graphql-multi" {
			err = errors.Join(err, &pgconn.PgError{Code: "55P03", Message: fixtureSecret})
		}
		legacy.Error(ctx, errutil.MapDBError(graphql.ErrorOnPath(ctx, err)))
		h.watchBackendLogs(&pipe)
		h.closeResources()
		return
	case "single", "joined", "wrapped-join", "multi-wrap", "ignore-join", "slog-join":
		if mode == "ignore-join" {
			h.IgnoreErrorsWith(sql.ErrNoRows.Error())
		} else {
			h.ExpectBackendError(sql.ErrNoRows.Error())
		}
		unexpected := &pgconn.PgError{Code: "55P03", Message: fixtureSecret}
		err := errors.Join(sql.ErrNoRows, unexpected)
		switch mode {
		case "single":
			err = fmt.Errorf("lookup: %w", errors.Join(sql.ErrNoRows, nil))
		case "wrapped-join":
			err = fmt.Errorf("lookup: %w", err)
		case "multi-wrap":
			err = fmt.Errorf("lookup: %w, cleanup: %w", sql.ErrNoRows, unexpected)
		}
		if mode == "slog-join" {
			s := slog.New(&backendHandler{Handler: sloglogrus.Option{Logger: logger}.NewLogrusHandler()})
			s.With("error", err).Error("fixture")
		} else {
			legacy.Error(legacy.BackgroundContext(), err)
		}
		h.watchBackendLogs(&pipe)
		h.closeResources()
		return
	}
	emit := func() { logger.WithField("object", "first").WithError(errors.New(fixtureSecret)).Error("fixture") }
	if mode != "unregistered" && mode != "queued" {
		h.ExpectBackendError(fixtureSecret)
	}
	switch mode {
	case "missing":
	case "reordered":
		// Hooks assign IDs before concurrent producers acquire the output lock.
		// Event 1 cannot satisfy a second expectation registered after emission.
		emit()
		first := bytes.Clone(pipe.Bytes())
		pipe.Reset()
		h.ExpectBackendError(fixtureSecret)
		emit()
		pipe.Write(first)
	case "phase":
		h.phase.Store(stopping)
		emit()
	case "generation":
		h.generation.Add(1)
		emit()
	case "queued":
		emit()
		h.ExpectBackendError(fixtureSecret)
	case "late":
		emit()
		h.phase.Store(stopping)
		emit()
	default:
		emit()
	}
	raw := pipe.Bytes()
	replace := func(before, after string) { raw = bytes.Replace(raw, []byte(before), []byte(after), 1) }
	switch mode {
	case "duplicate":
		raw = append(raw, raw...)
	case "unknown":
		replace(`"HarnessEvent":1`, `"HarnessEvent":2`)
	case "missing-id":
		replace("HarnessEvent", "other")
	case "level":
		replace(`"level":"error"`, `"level":"info"`)
	case "association":
		replace(`"object":"first"`, `"object":"other"`)
	case "undelivered":
		raw = nil
	}
	h.watchBackendLogs(bytes.NewReader(raw))
	h.closeResources()
}
