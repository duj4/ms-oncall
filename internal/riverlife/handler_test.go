package riverlife

import (
	"context"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/internal/workgroup"
	"log/slog"
	"testing"
	"testing/synctest"
)

type delayedSink struct {
	slog.Handler
	release chan struct{}
	calls   int
}

func (s *delayedSink) Handle(context.Context, slog.Record) error {
	s.calls++
	<-s.release
	return nil
}

func TestWatcherLogsDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls workgroup.Group
		sink := &delayedSink{Handler: slog.Default().Handler(), release: make(chan struct{})}
		logger := slog.New(Handler{Handler: sink, Calls: &calls})
		go logger.WarnContext(t.Context(), "in-flight watcher")
		synctest.Wait()
		require.Equal(t, 1, sink.calls)
		calls.Stop()
		joined := make(chan struct{})
		go func() { calls.Wait(); close(joined) }()
		synctest.Wait()
		select {
		case <-joined:
			t.Fatal("released sink during write")
		default:
		}
		close(sink.release)
		<-joined
		logger.InfoContext(t.Context(), "late watcher")
		logger.With("job", 1).WithGroup("late").ErrorContext(t.Context(), "late callback")
		require.Equal(t, 1, sink.calls)
	})
}
