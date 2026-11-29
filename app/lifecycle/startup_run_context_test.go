package lifecycle

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagerStartupRunContextOwnership(t *testing.T) {
	t.Run("successful startup hands ownership to Run", func(t *testing.T) {
		runOwner := make(chan context.Context, 1)
		operation := make(chan context.Context, 1)
		mgr := NewManager(
			func(ctx context.Context) error { <-ctx.Done(); return nil },
			func(context.Context) error { return nil },
		)
		require.NoError(t, mgr.SetStartupFuncWithRunContext(func(startupCtx, runCtx context.Context) error {
			operation <- startupCtx
			runOwner <- runCtx
			return nil
		}))
		runCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- mgr.RunWithStartupContext(runCtx, t.Context()) }()
		require.NoError(t, mgr.WaitForStartup(t.Context()))
		owned := managerReceive(t, runOwner, "run ownership")
		require.ErrorIs(t, managerReceive(t, operation, "startup operation").Err(), context.Canceled)
		require.NoError(t, owned.Err())
		require.Equal(t, StatusReady, mgr.Status())
		require.NoError(t, mgr.Shutdown(t.Context()))
		require.NoError(t, managerReceive(t, done, "run exit"))
		require.ErrorIs(t, owned.Err(), context.Canceled)
	})

	t.Run("startup failure cancels ownership before publishing the error", func(t *testing.T) {
		want := errors.New("failed startup")
		var owner context.Context
		enteredRun := false
		mgr := NewManager(func(context.Context) error {
			enteredRun = true
			return nil
		}, func(context.Context) error { return nil })
		require.NoError(t, mgr.SetStartupFuncWithRunContext(func(_, runCtx context.Context) error {
			owner = runCtx
			return want
		}))
		require.ErrorIs(t, mgr.Run(t.Context()), want)
		require.ErrorIs(t, mgr.WaitForStartup(t.Context()), want)
		require.ErrorIs(t, owner.Err(), context.Canceled)
		require.False(t, enteredRun)
		require.NotEqual(t, StatusReady, mgr.Status())
		require.NoError(t, mgr.Shutdown(t.Context()))
	})
}
