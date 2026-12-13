package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"

	"github.com/riverqueue/apiframe/apiendpoint"
	"github.com/riverqueue/river/rivershared/baseservice"
	"github.com/riverqueue/river/rivershared/startstop"
	"riverqueue.com/riverui/uiendpoints"

	"github.com/target/goalert/internal/riverlife"
)

// Handler.Start returns before the caches start and exposes no Wait. Attach
// to the same SubServices that Handler starts and stops, leaving all HTTP
// routes and ownership of the stop sequence with RiverUI.
type uiServices struct {
	uiendpoints.Bundle
	services []*uiService
	cancel   context.CancelFunc
}

type uiEndpoint struct {
	apiendpoint.EndpointInterface
	services []startstop.Service
}

func (e uiEndpoint) SubServices() []startstop.Service { return e.services }

func (u *uiServices) MountEndpoints(a *baseservice.Archetype, l *slog.Logger, mux *http.ServeMux, opts *apiendpoint.MountOpts) []apiendpoint.EndpointInterface {
	endpoints := u.Bundle.MountEndpoints(a, l, mux, opts)
	for i, ep := range endpoints {
		source, ok := ep.(interface{ SubServices() []startstop.Service })
		if !ok {
			continue
		}
		wrapped := uiEndpoint{EndpointInterface: ep}
		for _, service := range source.SubServices() {
			s := &uiService{Service: service, done: make(chan struct{})}
			u.services = append(u.services, s)
			wrapped.services = append(wrapped.services, s)
		}
		endpoints[i] = wrapped
	}
	return endpoints
}

// An App is single-use. Startup and shutdown are serialized by its Manager.
// Capture Started before Stop can reset the underlying service's channels.
type uiService struct {
	startstop.Service
	run   context.Context
	ready <-chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (s *uiService) Start(ctx context.Context) error {
	s.run = riverlife.UIRun(ctx)
	if err := s.Service.Start(s.run); err != nil {
		s.Stop()
		return err
	}
	s.ready = s.Service.Started()
	return nil
}

func (s *uiService) Started() <-chan struct{} { return s.ready }

func (s *uiService) Stop() {
	s.once.Do(func() {
		s.Service.Stop()
		if s.run != nil {
			riverlife.Retire(s.run)
		}
		close(s.done)
	})
}

func (u *uiServices) start(startup, run context.Context, start func(context.Context) error) error {
	if len(u.services) == 0 {
		return errors.New("river UI registered no background services")
	}
	if err := startup.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(run)
	u.cancel = cancel
	stop := context.AfterFunc(startup, cancel)
	defer stop()
	if err := start(ctx); err != nil {
		// StartAll synchronously stops previously started services.
		u.stop()
		return err
	}
	for _, s := range u.services {
		if s.ready == nil {
			u.stop()
			return errors.New("river UI did not start a registered service")
		}
		select {
		case <-ctx.Done():
			u.stop()
			return errors.Join(ctx.Err(), startup.Err())
		case <-s.ready:
		}
	}
	if err := errors.Join(startup.Err(), ctx.Err()); err != nil {
		u.stop()
		return err
	}
	return nil
}

// The manager owns cleanup even when an individual Shutdown caller times
// out. Both Run and shutdown can join this same completion barrier.
func (u *uiServices) stop() {
	if u == nil || u.cancel == nil {
		return
	}
	u.cancel()
	for _, s := range u.services {
		if s.ready != nil {
			<-s.done
		}
	}
}
