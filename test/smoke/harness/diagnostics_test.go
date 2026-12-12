package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	sloglogrus "github.com/samber/slog-logrus/v2"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// Any invocation would re-enter a logger or block the producer.
type opaqueCause struct{}

func (opaqueCause) Error() string { panic("unexpected formatting") }
func (opaqueCause) Is(error) bool { panic("unexpected comparison") }
func (opaqueCause) As(any) bool   { panic("unexpected conversion") }
func (opaqueCause) Unwrap() error { panic("unexpected unwrap") }

func TestBackendObserver(t *testing.T) {
	t.Run("producer", func(t *testing.T) {
		h := &Harness{t: t}
		o := &backendObserver{h: h}
		h.backendDiagnostics.Lock()
		defer h.backendDiagnostics.Unlock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = o.Fire(&logrus.Entry{Data: logrus.Fields{logrus.ErrorKey: opaqueCause{}}})
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("hook waited on diagnostic sink")
		}
		v, ok := h.backendEvents.LoadAndDelete(uint64(1))
		require.True(t, ok)
		require.Equal(t, "unknown", v.(backendEvent).class)
	})
	t.Run("slog", func(t *testing.T) {
		h := &Harness{t: t}
		l := logrus.New()
		l.SetOutput(io.Discard)
		l.AddHook(&backendObserver{h: h})
		logger := slog.New(&backendHandler{Handler: sloglogrus.Option{Logger: l}.NewLogrusHandler()}).With("module", "test").WithGroup("nested")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		logger.ErrorContext(ctx, "withheld", "err", fmt.Errorf("private: %w", context.Canceled))
		logger.ErrorContext(ctx, "withheld", "error", "context canceled")
		for i, want := range []string{"canceled", "text-only"} {
			v, ok := h.backendEvents.LoadAndDelete(uint64(i + 1))
			require.True(t, ok)
			ev := v.(backendEvent)
			require.Equal(t, want, ev.class)
			require.True(t, ev.done)
			require.Contains(t, ev.site, "diagnostics_test.go:")
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		h := &Harness{t: t, logsDone: make(chan struct{})}
		var evidence, pipe bytes.Buffer
		h.SetD08EngineEvidence(&evidence)
		logger := logrus.New()
		logger.SetOutput(&pipe)
		logger.SetFormatter(&logrus.JSONFormatter{})
		hook := &backendObserver{h: h}
		logger.AddHook(hook)
		const count = 64
		const marker = "synthetic-private-data"
		var wg sync.WaitGroup
		for i := range count {
			h.ExpectBackendError(marker)
			wg.Go(func() {
				h.phase.Store(uint32(i % 5))
				logger.WithError(fmt.Errorf("%s: %w", marker, context.Canceled)).Error(marker)
			})
		}
		wg.Wait()
		require.Equal(t, uint64(count), hook.sequence.Load())
		decoder := json.NewDecoder(bytes.NewReader(pipe.Bytes()))
		seen := map[uint64]bool{}
		for range count {
			var entry struct{ HarnessEvent uint64 }
			require.NoError(t, decoder.Decode(&entry))
			require.NotZero(t, entry.HarnessEvent)
			require.False(t, seen[entry.HarnessEvent])
			seen[entry.HarnessEvent] = true
		}
		h.closing = true
		h.watchBackendLogs(&pipe)
		require.Empty(t, h.expectedBackendErrors)
		require.NotContains(t, evidence.String(), marker)
		require.Equal(t, count, bytes.Count(evidence.Bytes(), []byte("IGNORE[ERROR]")))
		h.backendEvents.Range(func(_, _ any) bool { t.Error("event not consumed"); return false })
		// After a failed drain, cleanup can end diagnostics concurrently.
		for range count {
			wg.Go(h.endBackendDiagnostics)
			wg.Go(func() { h.backendDiagnostic(false, "ending") })
		}
		wg.Wait()
		require.True(t, h.diagnosticsEnded)
	})
}
