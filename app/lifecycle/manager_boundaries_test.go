package lifecycle

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestManagerSeparateStartupDeadline(t *testing.T) {
	t.Run("startup-context-reaches-callback", func(t *testing.T) {
		entered := make(chan struct{})
		received := make(chan error, 1)
		startCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		mgr := NewManager(
			func(context.Context) error { return errors.New("run should not start") },
			func(context.Context) error { return nil },
		)
		require.NoError(t, mgr.SetStartupFunc(func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			received <- ctx.Err()
			return ctx.Err()
		}))
		done := make(chan error, 1)
		go func() { done <- mgr.RunWithStartupContext(t.Context(), startCtx) }()
		managerReceive(t, entered, "startup callback")
		cancel()
		require.ErrorIs(t, managerReceive(t, received, "callback cancellation"), context.Canceled)
		require.ErrorIs(t, managerReceive(t, done, "failed startup"), context.Canceled)
		require.ErrorIs(t, mgr.WaitForStartup(t.Context()), context.Canceled)
		require.NoError(t, mgr.Shutdown(t.Context()))
	})
	t.Run("ready-run-outlives-startup", func(t *testing.T) {
		running := make(chan struct{})
		mgr := NewManager(func(ctx context.Context) error {
			close(running)
			<-ctx.Done()
			return nil
		}, func(context.Context) error { return nil })
		startCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- mgr.RunWithStartupContext(t.Context(), startCtx) }()
		require.NoError(t, mgr.WaitForStartup(t.Context()))
		managerReceive(t, running, "run callback")
		cancel()
		require.Equal(t, StatusReady, mgr.Status())
		select {
		case <-done:
			t.Fatal("startup context stopped the ready run")
		default:
		}
		require.NoError(t, mgr.Shutdown(t.Context()))
		require.NoError(t, managerReceive(t, done, "run exit"))
	})
}

func TestManagerShutdownRetainsInFlightTransition(t *testing.T) {
	for _, stage := range []string{"startup", "pause", "resume", "recovery", "shutdown"} {
		t.Run(stage, func(t *testing.T) {
			entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			block := func(ctx context.Context) error {
				close(entered)
				<-ctx.Done()
				close(canceled)
				<-release
				return ctx.Err()
			}
			closed := make(chan struct{})
			mgr := NewManager(func(ctx context.Context) error { <-ctx.Done(); return nil }, func(ctx context.Context) error {
				defer close(closed)
				if stage == "shutdown" {
					return block(ctx)
				}
				return nil
			})
			if stage == "startup" {
				require.NoError(t, mgr.SetStartupFunc(block))
			}
			started := make(chan error, 1)
			go func() { started <- mgr.Run(t.Context()) }()
			if stage != "startup" {
				require.NoError(t, mgr.WaitForStartup(t.Context()))
			}
			var transition chan error
			switch stage {
			case "pause":
				require.NoError(t, mgr.SetPauseResumer(PauseResumerFunc(block, func(context.Context) error { return nil })))
				transition = make(chan error, 1)
				go func() { transition <- mgr.Pause(t.Context()) }()
			case "recovery":
				require.NoError(t, mgr.SetPauseResumer(PauseResumerFunc(
					func(context.Context) error { return errors.New("partial pause") }, block,
				)))
				transition = make(chan error, 1)
				go func() { transition <- mgr.Pause(t.Context()) }()
			case "resume":
				require.NoError(t, mgr.SetPauseResumer(PauseResumerFunc(func(context.Context) error { return nil }, block)))
				require.NoError(t, mgr.Pause(t.Context()))
				transition = make(chan error, 1)
				go func() { transition <- mgr.Resume(t.Context()) }()
			}
			if stage != "shutdown" {
				managerReceive(t, entered, "transition entry")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, mgr.Shutdown(ctx), context.DeadlineExceeded)
			managerReceive(t, canceled, "blocked callback cancellation")
			select {
			case <-closed:
				t.Fatal("shutdown reported completion while the callback was blocked")
			default:
			}
			unblock()
			if stage == "shutdown" {
				require.ErrorIs(t, mgr.Shutdown(t.Context()), context.DeadlineExceeded)
			} else {
				require.NoError(t, mgr.Shutdown(t.Context()))
			}
			managerReceive(t, closed, "shutdown completion")
			if transition != nil {
				require.ErrorIs(t, managerReceive(t, transition, "transition exit"), ErrShutdown)
			}
			require.NoError(t, managerReceive(t, started, "run exit"))
		})
	}
}

func TestPreparedResourcesShutdownDoesNotPublishStartupSuccess(t *testing.T) {
	var stopped bool
	mgr := NewManager(
		func(context.Context) error { return errors.New("run should not start") },
		func(context.Context) error { stopped = true; return nil },
		WithPreparedResources(),
	)
	require.NoError(t, mgr.Shutdown(t.Context()))
	require.True(t, stopped)
	require.ErrorIs(t, mgr.WaitForStartup(t.Context()), ErrShutdown)
	require.ErrorIs(t, mgr.Run(t.Context()), ErrShutdown)
}
