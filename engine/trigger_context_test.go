package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/target/goalert/app/lifecycle"
)

func TestTriggerContextWaitsAndCancels(t *testing.T) {
	p := &Engine{triggerCh: make(chan struct{}), shutdownCh: make(chan struct{}), runLoopExit: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if err := p.TriggerContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("pending trigger did not follow its context")
	}

	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	go func() {
		select {
		case p.triggerCh <- struct{}{}:
		case <-ctx.Done():
		}
	}()
	if err := p.TriggerContext(ctx); err != nil {
		t.Fatal("live engine trigger did not handshake")
	}
	close(p.runLoopExit)
	if err := p.TriggerContext(ctx); !errors.Is(err, lifecycle.ErrShutdown) {
		t.Fatal("stopped engine accepted a new trigger")
	}
}
