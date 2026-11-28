package lifecycle

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/riverqueue/river/rivershared/startstop"
	"github.com/stretchr/testify/require"
)

func startRecoveryTestManager(t *testing.T, participant PauseResumer) *Manager {
	t.Helper()
	runCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	mgr := NewManager(func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	}, func(context.Context) error { return nil })
	require.NoError(t, mgr.SetPauseResumer(participant))
	done := make(chan error, 1)
	go func() { done <- mgr.Run(runCtx) }()
	require.NoError(t, mgr.WaitForStartup(t.Context()))
	t.Cleanup(func() {
		require.NoError(t, mgr.Shutdown(context.Background()))
		require.NoError(t, <-done)
	})
	return mgr
}

func TestManagerPauseCancellationAndRecovery(t *testing.T) {
	t.Run("late success is compensated before Ready", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			late, releasePause := managerTestBarrier()
			compensation, releaseRecovery := managerTestBarrier()
			recCtx := make(chan context.Context, 1)
			mgr := startRecoveryTestManager(t, PauseResumerFunc(func(ctx context.Context) error {
				<-ctx.Done()
				<-late
				return nil
			}, func(ctx context.Context) error {
				recCtx <- ctx
				<-compensation
				return nil
			}))
			t.Cleanup(releasePause)
			t.Cleanup(releaseRecovery)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- mgr.Pause(ctx) }()
			<-mgr.PauseWait()
			cancel()
			err := <-result
			var pending *TransitionPendingError
			require.ErrorAs(t, err, &pending)
			require.ErrorIs(t, err, context.Canceled)
			require.Equal(t, StatusPausing, mgr.Status())

			releasePause()
			restoreCtx := <-recCtx
			require.NoError(t, restoreCtx.Err())
			_, bounded := restoreCtx.Deadline()
			require.True(t, bounded)
			require.Equal(t, StatusRecovering, mgr.Status())
			resume := make(chan error, 3)
			for range 3 {
				go func() { resume <- mgr.Resume(t.Context()) }()
			}
			synctest.Wait()
			require.Empty(t, resume)
			releaseRecovery()
			require.ErrorIs(t, pending.Wait(t.Context()), context.Canceled)
			for range 3 {
				require.NoError(t, <-resume)
			}
			require.Empty(t, recCtx, "compensation and Resume must share the transition")
			require.Equal(t, StatusReady, mgr.Status())
			require.False(t, mgr.IsPausing())
		})
	})

	t.Run("pause commit wins before cancellation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mgr := startRecoveryTestManager(t, PauseResumerFunc(
				func(context.Context) error { return nil },
				func(context.Context) error { return nil },
			))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- mgr.Pause(ctx) }()
			synctest.Wait()
			require.Equal(t, StatusPaused, mgr.Status())
			cancel()
			require.NoError(t, <-result)
			require.NoError(t, mgr.Pause(t.Context()))
			require.NoError(t, mgr.Resume(t.Context()))
			require.Equal(t, StatusReady, mgr.Status())
		})
	})

	t.Run("partial success and failed compensation require a retry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pauseErr := errors.New("second participant failed")
			firstPaused := make(chan struct{})
			firstResumes := 0
			secondResumes := 0
			mgr := startRecoveryTestManager(t, MultiPauseResume(
				PauseResumerFunc(func(context.Context) error {
					close(firstPaused)
					return nil
				}, func(ctx context.Context) error {
					firstResumes++
					if firstResumes == 1 {
						<-ctx.Done()
						return ctx.Err()
					}
					return nil
				}),
				PauseResumerFunc(func(context.Context) error {
					<-firstPaused
					return pauseErr
				}, func(context.Context) error { secondResumes++; return nil }),
			))
			err := mgr.Pause(t.Context())
			require.ErrorIs(t, err, pauseErr)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Equal(t, StatusRecoveryFailed, mgr.Status())
			require.True(t, mgr.IsPausing())
			require.ErrorIs(t, mgr.Pause(t.Context()), context.DeadlineExceeded)
			require.NoError(t, mgr.Resume(t.Context()))
			require.Equal(t, StatusReady, mgr.Status())
			require.Equal(t, 2, firstResumes)
			require.Equal(t, 2, secondResumes)
		})
	})
}

// The original FIX2 independent probe used River 0.39's actual StopInit.
// Its cancellation irreversibly stops fetch even while a worker is draining.
func TestManagerRiverFetchStopsBeforeStopSucceeds(t *testing.T) {
	var river startstop.BaseStartStop
	runCtx, stopRun := context.WithCancel(t.Context())
	defer stopRun()
	fetch, active, started, stopped := river.StartInit(runCtx)
	require.True(t, active)
	started()
	drain, finishDrain := managerTestBarrier()
	defer finishDrain()
	go func() { <-drain; stopped() }()
	restarted := make(chan context.Context, 1)
	mgr := startRecoveryTestManager(t, PauseResumerFunc(func(ctx context.Context) error {
		_, done, finalize := river.StopInit()
		select {
		case <-ctx.Done():
			finalize(false)
			return ctx.Err()
		case <-done:
			finalize(true)
			return nil
		}
	}, func(ctx context.Context) error {
		_, done, finalize := river.StopInit()
		select {
		case <-ctx.Done():
			finalize(false)
			return ctx.Err()
		case <-done:
			finalize(true)
		}
		next, active, started, stop := river.StartInit(runCtx)
		if !active {
			return errors.New("old River generation still owns fetch")
		}
		started()
		restarted <- next
		go func() { <-next.Done(); stop() }()
		return nil
	}))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- mgr.Pause(ctx) }()
	managerReceive(t, fetch.Done(), "River fetch stop")
	cancel()
	err := managerReceive(t, result, "canceled Pause")
	var pending *TransitionPendingError
	require.ErrorAs(t, err, &pending)
	require.NotEqual(t, StatusReady, mgr.Status())
	require.Empty(t, restarted)
	finishDrain()
	require.ErrorIs(t, pending.Wait(t.Context()), context.Canceled)
	require.NoError(t, mgr.Resume(t.Context()))
	require.NoError(t, managerReceive(t, restarted, "new River generation").Err())
	require.Equal(t, StatusReady, mgr.Status())
}
