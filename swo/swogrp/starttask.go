package swogrp

import (
	"context"
	"fmt"
	"time"
)

const lifecycleTaskTimeout = 30 * time.Second

type taskRun struct {
	cancel context.CancelFunc
}

func (t *TaskMgr) startTask(fn func(context.Context) error, successMsg string) {
	if t.activeTask != nil {
		panic("already running a task")
	}

	ctx, cancel := context.WithCancel(t.cfg.Logger.BackgroundContext())
	task := &taskRun{cancel: cancel}
	t.activeTask = task

	ackID := t.lastMsgID
	ctx = withMsgID(ctx, ackID)

	go func() {
		defer cancel()
		err := fn(ctx)
		t.mx.Lock()
		defer t.mx.Unlock()
		if t.activeTask != task {
			// A reset or cancel can supersede a callback that is still
			// returning. That callback no longer owns a cluster message.
			return
		}
		if err != nil {
			t.sendAck(ctx, "error", err.Error(), ackID)
		} else {
			t.sendAck(ctx, successMsg, nil, ackID)
		}
		t.activeTask = nil
	}()
}

func (t *TaskMgr) cancel() {
	if t.activeTask != nil {
		t.activeTask.cancel()
		t.activeTask = nil
	}
	t.cfg.Executor.Cancel()

	// The canceled task's context cannot be used for recovery. Resume
	// joins the app's in-flight pause compensation before trying again.
	ctx, cancel := context.WithTimeout(t.cfg.Logger.BackgroundContext(), lifecycleTaskTimeout)
	defer cancel()
	if err := t.cfg.ResumeFunc(ctx); err != nil {
		err = fmt.Errorf("restore local processing after switchover: %w", err)
		t.cfg.Logger.Error(ctx, err)
		if t.lastError != "" {
			t.lastError += "\n"
		}
		t.lastError += err.Error()
	}
}
