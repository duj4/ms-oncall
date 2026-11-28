package swogrp

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/util/log"
)

type taskTestExecutor struct{ canceled bool }

func (*taskTestExecutor) Sync(context.Context) error { return nil }
func (*taskTestExecutor) Exec(context.Context) error { return nil }
func (e *taskTestExecutor) Cancel()                  { e.canceled = true }

func TestCanceledTaskCannotReportForNextTask(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		executor := new(taskTestExecutor)
		restoration := errors.New("restoration failed")
		oldRelease := make(chan struct{})
		newRelease := make(chan struct{})

		mgr := &TaskMgr{cfg: Config{
			Logger: log.NewLogger(), Executor: executor,
			ResumeFunc: func(ctx context.Context) error {
				require.True(t, executor.canceled)
				require.NoError(t, ctx.Err())
				_, bounded := ctx.Deadline()
				require.True(t, bounded)
				return restoration
			},
		}}
		mgr.startTask(func(ctx context.Context) error {
			<-ctx.Done()
			<-oldRelease
			return nil
		}, "paused")
		mgr.mx.Lock()
		mgr.cancel()
		require.ErrorContains(t, errors.New(mgr.lastError), restoration.Error())
		mgr.startTask(func(ctx context.Context) error {
			<-ctx.Done()
			<-newRelease
			return ctx.Err()
		}, "paused")
		replacement := mgr.activeTask
		mgr.mx.Unlock()
		close(oldRelease)
		synctest.Wait()
		require.Same(t, replacement, mgr.activeTask)

		mgr.mx.Lock()
		mgr.cancel()
		mgr.mx.Unlock()
		close(newRelease)
		synctest.Wait()
		require.Nil(t, mgr.activeTask)
	})
}
