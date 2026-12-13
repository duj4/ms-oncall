package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/riverqueue/river/rivershared/startstop"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app/lifecycle"
)

type uiProbe struct {
	start func(context.Context) error
	ready chan struct{}
	stop  func()
}

func (p uiProbe) Start(ctx context.Context) error { return p.start(ctx) }
func (p uiProbe) Started() <-chan struct{}        { return p.ready }
func (p uiProbe) Stop()                           { p.stop() }

func wrapProbe(p uiProbe) *uiService {
	return &uiService{Service: p, done: make(chan struct{})}
}

func TestUIFailedStartup(t *testing.T) {
	var u *uiServices
	u.stop()
	u = &uiServices{}
	u.stop()
	require.Error(t, u.start(t.Context(), t.Context(), nil))
	fault := errors.New("start failed")
	var joined int
	s := wrapProbe(uiProbe{start: func(context.Context) error { return nil }, ready: make(chan struct{}), stop: func() { joined++ }})
	f := wrapProbe(uiProbe{start: func(context.Context) error { return fault }, stop: func() { joined++ }})
	u.services = []*uiService{s, f}
	start := func(ctx context.Context) error { return startstop.StartAll(ctx, s, f) }
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	require.ErrorIs(t, u.start(expired, t.Context(), start), context.DeadlineExceeded)
	require.Zero(t, joined)
	require.ErrorIs(t, u.start(t.Context(), t.Context(), start), fault)
	u.stop()
	require.Equal(t, 2, joined)
}

func TestUIShutdownOwnership(t *testing.T) {
	for _, mode := range []string{"starting", "running", "expired", "deadline", "run-canceled"} {
		t.Run(mode, func(t *testing.T) {
			started, stopping, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			ready := make(chan struct{})
			if mode != "starting" {
				close(ready)
			}
			run, cancel := context.WithCancel(t.Context())
			defer cancel()
			service := wrapProbe(uiProbe{
				start: func(ctx context.Context) error { close(started); return nil },
				ready: ready,
				stop:  func() { close(stopping); <-release },
			})
			u := &uiServices{services: []*uiService{service}}
			mgr := lifecycle.NewManager(func(ctx context.Context) error {
				<-ctx.Done()
				u.stop()
				return nil
			}, func(ctx context.Context) error {
				u.stop()
				return ctx.Err()
			}, lifecycle.WithPreparedResources())
			require.NoError(t, mgr.SetStartupFuncWithRunContext(func(startup, run context.Context) error {
				return u.start(startup, run, func(ctx context.Context) error {
					if err := service.Start(ctx); err != nil {
						return err
					}
					go func() { <-ctx.Done(); service.Stop() }()
					return nil
				})
			}))
			result := make(chan error, 1)
			go func() { result <- mgr.Run(run) }()
			awaitUI(t, started)
			if mode != "starting" {
				require.NoError(t, mgr.WaitForStartup(t.Context()))
			}
			if mode == "run-canceled" {
				cancel()
				awaitUI(t, stopping)
			}
			var budget context.Context
			var expire context.CancelFunc
			want := context.Canceled
			if mode == "deadline" {
				budget, expire = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				want = context.DeadlineExceeded
			} else {
				budget, expire = context.WithCancel(t.Context())
			}
			defer expire()
			if mode == "expired" {
				expire()
			}
			wait := make(chan error, 1)
			go func() { wait <- mgr.Shutdown(budget) }()
			awaitUI(t, stopping)
			select {
			case <-mgr.ShutdownDone():
				t.Fatal("published completion before service exit")
			default:
			}
			expire()
			require.ErrorIs(t, <-wait, want)
			select {
			case <-mgr.ShutdownDone():
				t.Fatal("expired wait released ownership")
			default:
			}
			unblock()
			awaitUI(t, mgr.ShutdownDone())
			awaitUI(t, service.done)
			require.ErrorIs(t, mgr.Shutdown(t.Context()), want)
			err := <-result
			if err != nil {
				require.Equal(t, "run-canceled", mode)
				require.ErrorIs(t, err, context.Canceled)
			}
		})
	}
}

func awaitUI(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("UI failed to reach lifecycle boundary")
	}
}
