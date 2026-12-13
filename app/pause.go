package app

import (
	"context"
	"sync"

	"github.com/target/goalert/app/lifecycle"
)

// LogBackgroundContext returns a context.Background with the application logger configured.
func (app *App) LogBackgroundContext() context.Context {
	return app.cfg.LegacyLogger.BackgroundContext()
}

func (app *App) Pause(ctx context.Context) error {
	return app.mgr.Pause(app.Context(ctx))
}

func (app *App) Resume(ctx context.Context) error {
	return app.mgr.Resume(app.Context(ctx))
}

func (app *App) _pause(ctx context.Context) error {
	return app.events.Stop(ctx)
}

func (app *App) _resume(ctx context.Context) error {
	return app.events.Start(ctx)
}

// The optional switchover coordinator is process-owned. Its message loop
// must not retain an application or call back after the application exits.
type swoCallbacks struct {
	mu  sync.RWMutex
	app *App
}

func (s *swoCallbacks) Pause(ctx context.Context) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.app == nil {
		return lifecycle.ErrShutdown
	}
	return s.app.Pause(ctx)
}

func (s *swoCallbacks) Resume(ctx context.Context) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.app == nil {
		return lifecycle.ErrShutdown
	}
	return s.app.Resume(ctx)
}

func (s *swoCallbacks) detach() {
	s.mu.Lock()
	s.app = nil
	s.mu.Unlock()
}
