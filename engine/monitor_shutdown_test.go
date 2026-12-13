package engine

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/target/goalert/util/log"
)

type slowCycleSink struct{ writing, release chan struct{} }

func (s *slowCycleSink) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("slow cycle finished")) {
		close(s.writing)
		<-s.release
	}
	return len(p), nil
}

func TestMonitorCycleJoinsLastError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &slowCycleSink{make(chan struct{}), make(chan struct{})}
		logger := log.NewLogger()
		logger.SetOutput(sink)
		finish := monitorCycle(logger.BackgroundContext(), time.Now().Add(-6*time.Second))
		done := make(chan struct{})
		go func() { finish(); close(done) }()
		synctest.Wait()
		select {
		case <-sink.writing:
		default:
			t.Fatal("expected a slow cycle error")
		}
		select {
		case <-done:
			t.Error("returned while the monitor was reporting its error")
		default:
		}
		close(sink.release)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("cycle monitor did not exit")
		}
	})
}
