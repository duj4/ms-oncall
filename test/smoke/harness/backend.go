package harness

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type errorScope struct {
	substring, phase  string
	generation, after uint64
	joinedPostgres    bool
}

func (h *Harness) scope(text string) errorScope {
	return errorScope{substring: text, phase: h.eventPhase(), generation: h.generation.Load(), after: h.sequence.Load()}
}

func (s errorScope) matches(ev backendEvent, msg string) bool {
	if s.substring == "" || ev.level != "error" || ev.generation != s.generation || ev.phase != s.phase || ev.id <= s.after {
		return false
	}
	if s.joinedPostgres {
		return ev.joinedPostgres && msg == s.substring
	}
	return !ev.ambiguous && strings.Contains(msg, s.substring)
}

type expectedBackendError struct {
	errorScope
	matched chan struct{}
}

func (h *Harness) shouldIgnoreBackendError(ev backendEvent, msg string) bool {
	h.mx.Lock()
	defer h.mx.Unlock()

	// IDs are assigned at emission. The pipe may deliver a higher ID first.
	// Of equivalent matches consume the tightest lower bound, leaving older
	// expectations available to events already on their way to the pipe.
	// Keep registration order for ties and different message patterns.
	i := -1
	for j, candidate := range h.expectedBackendErrors {
		if !candidate.matches(ev, msg) {
			continue
		}
		if i < 0 {
			i = j
			continue
		}
		current := h.expectedBackendErrors[i]
		if candidate.substring == current.substring && candidate.after > current.after {
			i = j
		}
	}
	if i >= 0 {
		expected := h.expectedBackendErrors[i]
		copy(h.expectedBackendErrors[i:], h.expectedBackendErrors[i+1:])
		h.expectedBackendErrors[len(h.expectedBackendErrors)-1] = nil
		h.expectedBackendErrors = h.expectedBackendErrors[:len(h.expectedBackendErrors)-1]
		close(expected.matched)
		return true
	}
	for _, scope := range h.ignoreErrors {
		if scope.matches(ev, msg) {
			return true
		}
	}
	return false
}

// ExpectBackendError allows exactly one backend error containing substr and
// returns a function that waits for that expectation to be consumed.
func (h *Harness) ExpectBackendError(substr string) func() {
	h.t.Helper()
	return h.expectBackendError(substr, false)
}

// ExpectJoinedPostgresError checks the complete pair emitted by an operation
// that joins a plain operation label and its PostgreSQL error. Neither a
// substring nor an additional cause can satisfy this expectation.
func (h *Harness) ExpectJoinedPostgresError(operation, code, message string) func() {
	h.t.Helper()
	pg := &pgconn.PgError{Severity: "ERROR", Code: code, Message: message}
	return h.expectBackendError(operation+"\n"+pg.Error(), true)
}

func (h *Harness) expectBackendError(substr string, joinedPostgres bool) func() {
	h.t.Helper()
	h.mx.Lock()
	expected := &expectedBackendError{errorScope: h.scope(substr), matched: make(chan struct{})}
	expected.joinedPostgres = joinedPostgres
	h.expectedBackendErrors = append(h.expectedBackendErrors, expected)
	h.mx.Unlock()

	return func() {
		h.t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-expected.matched:
			return
		case <-timer.C:
		}

		h.mx.Lock()
		pending := false
		for i, candidate := range h.expectedBackendErrors {
			if candidate != expected {
				continue
			}
			copy(h.expectedBackendErrors[i:], h.expectedBackendErrors[i+1:])
			h.expectedBackendErrors[len(h.expectedBackendErrors)-1] = nil
			h.expectedBackendErrors = h.expectedBackendErrors[:len(h.expectedBackendErrors)-1]
			pending = true
			break
		}
		h.mx.Unlock()
		if pending {
			h.t.Error("expected backend error was not observed (match text withheld)")
			return
		}

		// The log watcher consumed the expectation immediately before the timer
		// fired and will close matched after removing it.
		<-expected.matched
	}
}

// SetD08EngineEvidence attaches the D08 file sink before starting the harness.
func (h *Harness) SetD08EngineEvidence(w io.Writer) {
	h.backendEvidence = w
}

type backendEvidence struct {
	Level          string `json:"level"`
	Classification string `json:"classification"`
}

func (h *Harness) watchBackendLogs(r io.Reader) {
	defer close(h.logsDone)
	dec := json.NewDecoder(r)
	evidence := h.backendEvidence
	writeEvidence := func(level, classification string) {
		if evidence == nil {
			return
		}
		if err := json.NewEncoder(evidence).Encode(backendEvidence{Level: level, Classification: classification}); err != nil {
			h.backendDiagnostic(true, "write D08 engine evidence failed (details withheld)")
			evidence = nil
		}
	}

	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if err != nil {
			// Decoder is unrecoverable; must keep draining the pipe so backend
			// writers don't block forever. Without this, a parse failure here
			// can deadlock app startup/shutdown.
			if err != io.EOF || !h.isClosing() {
				h.backendDiagnostic(true, "failed to read JSON logs (details withheld)")
			}
			_, _ = io.Copy(io.Discard, r)
			return
		}

		// Error is json.RawMessage because some log entries emit it as an object
		// (e.g. structured errors) rather than a string.
		var entry struct {
			HarnessEvent      json.RawMessage
			HarnessGeneration uint64
			HarnessPhase      string
			Error             json.RawMessage
			Message           string `json:"msg"`
			Source            string
			Level             string
			SQL               string
			ProviderType      string
			URL               string
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			writeEvidence("UNKNOWN", "invalid log entry")
			h.backendDiagnostic(true, "Backend: failed to parse log entry (details withheld)")
			continue
		}

		isError := entry.Level == "error" || entry.Level == "fatal" || entry.Level == "panic"
		var id uint64
		var event backendEvent
		if entry.HarnessEvent != nil {
			if !isError || json.Unmarshal(entry.HarnessEvent, &id) != nil || id == 0 {
				h.backendDiagnostic(true, "invalid backend event identity")
				continue
			}
			stored, ok := h.backendEvents.LoadAndDelete(id)
			if !ok {
				h.backendDiagnostic(true, "unknown or repeated backend event")
				continue
			}
			event = stored.(backendEvent)
			if event.id != id || event.level != entry.Level || event.phase != entry.HarnessPhase ||
				event.generation != entry.HarnessGeneration || event.digest != sha256.Sum256(raw) {
				h.backendDiagnostic(true, "mismatched backend event")
				continue
			}
			h.backendDiagnostic(false, "Backend event=%d phase=%s site=%s class=%s ctx_done=%t generation=%d", id, event.phase, event.site, event.class, event.done, event.generation)
		} else if isError {
			if h.observed {
				h.backendDiagnostic(true, "missing backend event identity")
				continue
			}
			// A standalone unhooked reader has no producer identity to consume.
			event = backendEvent{phase: h.eventPhase(), level: entry.Level, id: h.sequence.Add(1), generation: h.generation.Load()}
		}
		errorMessage := string(entry.Error)
		var stringError string
		if json.Unmarshal(entry.Error, &stringError) == nil {
			errorMessage = stringError
		}
		if isError && h.shouldIgnoreBackendError(event, errorMessage) {
			entry.Level = "ignore[" + entry.Level + "]"
		}
		level, classification := safeBackendLevel(entry.Level), safeBackendError(entry.Error)
		writeEvidence(level, classification)
		if entry.Level == "error" || entry.Level == "fatal" || entry.Level == "panic" {

			h.backendDiagnostic(true, "Backend: %s: %s (event=%d)", level, classification, id)
			continue
		} else {
			h.backendDiagnostic(level == "UNKNOWN", "Backend: %s: %s", level, classification)
		}
	}
}

func (h *Harness) backendDiagnostic(fail bool, format string, args ...any) {
	h.backendDiagnostics.Lock()
	defer h.backendDiagnostics.Unlock()
	if h.diagnosticsEnded {
		return
	}
	if fail {
		h.t.Errorf(format, args...)
		return
	}
	h.t.Logf(format, args...)
}

func (h *Harness) endBackendDiagnostics() {
	h.backendDiagnostics.Lock()
	defer h.backendDiagnostics.Unlock()
	h.diagnosticsEnded = true
}

// Free-form backend fields (including msg, Source and raw JSON) can contain a
// DSN even at non-error levels. Keep matching and failure decisions on the
// original entry above, but only render allowlisted diagnostic fields.
func safeBackendLevel(level string) string {
	switch level {
	case "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic",
		"ignore[trace]", "ignore[debug]", "ignore[info]", "ignore[warn]", "ignore[warning]",
		"ignore[error]", "ignore[fatal]", "ignore[panic]":
		return strings.ToUpper(level)
	default:
		return "UNKNOWN"
	}
}

func safeBackendError(raw json.RawMessage) string {
	var fields struct {
		Code string
	}
	if json.Unmarshal(raw, &fields) == nil && fields.Code != "" {
		return safeDBError(&pgconn.PgError{Code: fields.Code})
	}
	return "log details withheld"
}
