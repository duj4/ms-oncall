package lifecycle

import (
	"context"

	"github.com/pkg/errors"
)

// Status represents lifecycle state.
type Status int

// Possible states.
const (
	StatusUnknown Status = iota
	StatusStarting
	StatusReady
	StatusShutdown
	StatusPausing
	StatusPaused
	StatusResuming
)

// Static errors
var (
	ErrAlreadyStarted   = errors.New("already started")
	ErrShutdown         = errors.New("shutting down")
	ErrNotStarted       = errors.New("not started")
	ErrPauseUnsupported = errors.New("pause not supported or unset")
)

// Manager is used to wrap lifecycle methods with strong guarantees.
type Manager struct {
	startupFunc       func(context.Context) error
	runFunc           func(context.Context) error
	shutdownFunc      func(context.Context) error
	pauseResume       PauseResumer
	preparedResources bool

	status chan Status

	startupCancel func()
	startupDone   chan struct{}
	startupErr    error

	runCancel func()
	runDone   chan struct{}

	shutdownDone chan struct{}
	shutdownErr  error

	pauseCancel  func()
	pauseDone    chan struct{}
	pauseStart   chan struct{}
	isPausing    bool
	resumeCancel context.CancelFunc
	resumeDone   chan struct{}
}

var (
	_ Pausable     = &Manager{}
	_ PauseResumer = &Manager{}
)

// WithPreparedResources lets shutdown release resources already allocated before Run.
func WithPreparedResources() func(*Manager) {
	return func(m *Manager) { m.preparedResources = true }
}

// NewManager will construct a new manager wrapping the provided
// run and shutdown funcs.
func NewManager(run, shutdown func(context.Context) error, options ...func(*Manager)) *Manager {
	mgr := &Manager{
		runFunc:      run,
		shutdownFunc: shutdown,

		runDone:      make(chan struct{}),
		startupDone:  make(chan struct{}),
		shutdownDone: make(chan struct{}),
		pauseStart:   make(chan struct{}),
		status:       make(chan Status, 1),
	}
	for _, option := range options {
		option(mgr)
	}
	mgr.status <- StatusUnknown
	return mgr
}

// SetStartupFunc can be used to optionally specify a startup function that
// will be called before calling run.
func (m *Manager) SetStartupFunc(fn func(context.Context) error) error {
	s := <-m.status
	switch s {
	case StatusShutdown:
		m.status <- s
		return ErrShutdown
	case StatusUnknown:
		m.startupFunc = fn
		m.status <- s
		return nil
	default:
		m.status <- s
		return ErrAlreadyStarted
	}
}

// SetPauseResumer will set the PauseResumer used by Pause and Resume methods.
func (m *Manager) SetPauseResumer(pr PauseResumer) error {
	s := <-m.status
	if m.isPausing || s == StatusPausing || s == StatusPaused || s == StatusResuming {
		m.status <- s
		return errors.New("cannot SetPauseResumer during pause operation")
	}
	m.pauseResume = pr
	m.status <- s
	return nil
}

// IsPausing will return true if the manager is in a state of
// pause, or is currently fulfilling a Pause request.
func (m *Manager) IsPausing() bool {
	s := <-m.status
	isPausing := m.isPausing
	m.status <- s
	switch s {
	case StatusPausing, StatusPaused, StatusResuming:
		return true
	case StatusShutdown:
		return true
	}
	return isPausing
}

// PauseWait will return a channel that blocks until a pause operation begins.
func (m *Manager) PauseWait() <-chan struct{} {
	s := <-m.status
	ch := m.pauseStart
	m.status <- s
	return ch
}

// WaitForStartup will wait for startup to complete (even if failed or shutdown).
// err is nil unless context deadline is reached or startup produced an error.
func (m *Manager) WaitForStartup(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.startupDone:
		return m.startupErr
	}
}

// Status returns the current status.
func (m *Manager) Status() Status {
	s := <-m.status
	m.status <- s
	return s
}

// Run starts the main loop.
func (m *Manager) Run(ctx context.Context) error {
	return m.RunWithStartupContext(ctx, ctx)
}

// RunWithStartupContext allows startup to expire independently of a healthy run.
func (m *Manager) RunWithStartupContext(ctx, startupCtx context.Context) error {
	s := <-m.status
	switch s {
	case StatusShutdown:
		m.status <- s
		return ErrShutdown
	case StatusUnknown:
		// ok
	default:
		m.status <- s
		return ErrAlreadyStarted
	}

	startCtx, cancel := context.WithCancel(startupCtx)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	defer cancel()
	m.startupCancel = cancel
	startupFunc := m.startupFunc
	m.status <- StatusStarting

	var startupErr error
	if startCtx.Err() == nil && ctx.Err() == nil && startupFunc != nil {
		startupErr = startupFunc(startCtx)
	}

	s = <-m.status
	if s == StatusStarting && startupErr == nil {
		startupErr = startCtx.Err()
		if startupErr == nil {
			startupErr = ctx.Err()
		}
	}
	m.startupErr = startupErr
	stop()
	cancel()

	switch s {
	case StatusShutdown:
		if m.preparedResources && m.startupErr == nil {
			m.startupErr = ErrShutdown
		}
		close(m.startupDone)
		m.status <- s
		// no error on shutdown while starting
		return nil
	case StatusStarting:
		if m.startupErr != nil {
			m.status <- s
			close(m.startupDone)
			return m.startupErr
		}
		// ok
	default:
		m.status <- s
		panic("unexpected lifecycle state")
	}

	runCtx, runCancel := context.WithCancel(ctx)
	m.runCancel = runCancel
	defer runCancel()
	close(m.startupDone)
	m.status <- StatusReady

	err := m.runFunc(runCtx)
	close(m.runDone)
	s = <-m.status
	m.status <- s
	if s == StatusShutdown {
		select {
		case <-m.shutdownDone:
		case <-ctx.Done():
			if err == nil {
				return ctx.Err()
			}
		}
	}

	return err
}

// Shutdown starts one owned shutdown operation. Each caller can stop waiting
// independently. Completion is published only after the operation finishes.
func (m *Manager) Shutdown(ctx context.Context) error {
	s := <-m.status
	if s == StatusShutdown {
		m.status <- s
		return m.waitForShutdown(ctx)
	}

	var pending <-chan struct{}
	var running bool
	switch s {
	case StatusUnknown:
		close(m.pauseStart)
		if m.preparedResources {
			m.startupErr = ErrShutdown
		}
		close(m.startupDone)
		if !m.preparedResources {
			close(m.shutdownDone)
			m.status <- StatusShutdown
			return nil
		}
	case StatusStarting:
		m.startupCancel()
		close(m.pauseStart)
		pending = m.startupDone
	case StatusPausing:
		m.pauseCancel()
		pending = m.pauseDone
		running = true
	case StatusResuming:
		close(m.pauseStart)
		m.resumeCancel()
		pending = m.resumeDone
		running = true
	case StatusReady:
		close(m.pauseStart)
		running = true
	case StatusPaused:
		running = true
	}

	shutdownCtx, cancel := context.WithCancel(ctx)
	m.status <- StatusShutdown
	go func() {
		defer close(m.shutdownDone)
		defer cancel()
		if running {
			// Abort Run promptly once the graceful budget expires, even
			// if a startup/transition/shutdown callback is still returning.
			stop := context.AfterFunc(shutdownCtx, m.runCancel)
			defer stop()
		}
		if pending != nil {
			<-pending
		}
		m.shutdownErr = m.shutdownFunc(shutdownCtx)
		if running {
			m.runCancel()
			<-m.runDone
		}
	}()
	return m.waitForShutdown(ctx)
}

func (m *Manager) waitForShutdown(ctx context.Context) error {
	select {
	case <-m.shutdownDone:
		return m.shutdownErr
	default:
	}
	select {
	case <-m.shutdownDone:
		return m.shutdownErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Pause will bein a pause operation.
// SetPauseResumer must have been called or ErrPauseUnsupported is returned.
//
// Pause is atomic and guarantees a paused state if nil is returned
// or normal operation otherwise.
func (m *Manager) Pause(ctx context.Context) error {
	s := <-m.status
	if m.pauseResume == nil {
		m.status <- s
		return ErrPauseUnsupported
	}
	switch s {
	case StatusShutdown:
		m.status <- s
		return ErrShutdown
	case StatusPaused:
		m.status <- s
		return nil
	case StatusResuming:
		resumeDone := m.resumeDone
		m.status <- s
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-resumeDone:
			return m.Pause(ctx)
		}
	case StatusPausing:
		pauseDone := m.pauseDone
		m.status <- s
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pauseDone:
			return m.Pause(ctx)
		}
	case StatusStarting, StatusUnknown:
		if m.isPausing {
			pauseDone := m.pauseDone
			m.status <- s
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-pauseDone:
				return m.Pause(ctx)
			}
		}
	case StatusReady:
		// ok
	}

	caller := ctx
	ctx, cancel := context.WithCancel(ctx)
	m.pauseCancel = cancel
	done := make(chan struct{})
	m.pauseDone = done
	m.isPausing = true
	delegated := false
	defer func() {
		if !delegated {
			cancel()
			close(done)
		}
	}()
	if s != StatusReady {
		m.status <- s
		select {
		case <-ctx.Done():
			s = <-m.status
			m.isPausing = false
			m.status <- s
			return ctx.Err()
		case <-m.startupDone:
		}

		s = <-m.status
		switch s {
		case StatusShutdown:
			m.isPausing = false
			m.status <- s
			return ErrShutdown
		case StatusReady:
			// ok
		case StatusStarting:
			// startupDone publishes startupErr even when startup failed.
			if m.startupErr != nil {
				m.isPausing = false
				m.status <- s
				return m.startupErr
			}
			fallthrough
		default:
			m.status <- s
			panic("unexpected lifecycle state")
		}
	}

	close(m.pauseStart)
	resumer := m.pauseResume
	delegated = true
	m.status <- StatusPausing
	var result error
	go func() {
		defer close(done)
		defer cancel()
		result = resumer.Pause(ctx)
		s := <-m.status
		m.isPausing = false
		switch {
		case s == StatusShutdown:
			result = ErrShutdown
		case result != nil:
			m.pauseStart = make(chan struct{})
			s = StatusReady
		default:
			s = StatusPaused
		}
		m.status <- s
	}()
	return waitTransition(caller, done, &result)
}

// A timed-out caller may leave while the manager still owns its transition.
// The result becomes readable only when the owning callback has returned.
func waitTransition(ctx context.Context, done <-chan struct{}, result *error) error {
	select {
	case <-done:
		return *result
	default:
	}
	select {
	case <-done:
		return *result
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Resume restores normal operation. A failed transition remains paused and can
// be retried. Shutdown retains ownership of any transition still in progress.
func (m *Manager) Resume(ctx context.Context) error {
	s := <-m.status
	if m.pauseResume == nil {
		m.status <- s
		return ErrPauseUnsupported
	}
	switch s {
	case StatusShutdown:
		m.status <- s
		return ErrShutdown
	case StatusUnknown, StatusStarting:
		if !m.isPausing {
			m.status <- s
			return nil
		}

		fallthrough
	case StatusPausing:
		m.pauseCancel()
		pauseDone := m.pauseDone
		m.status <- s
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pauseDone:
			return m.Resume(ctx)
		}
	case StatusResuming:
		done := m.resumeDone
		m.status <- s
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return m.Resume(ctx)
		}
	case StatusPaused:
	case StatusReady:
		m.status <- s
		return nil
	}

	resumeCtx, cancel := context.WithCancel(ctx)
	m.resumeCancel = cancel
	done := make(chan struct{})
	m.resumeDone = done
	resumer := m.pauseResume
	m.pauseStart = make(chan struct{})
	m.status <- StatusResuming

	var result error
	go func() {
		defer close(done)
		defer cancel()
		result = resumer.Resume(resumeCtx)
		s := <-m.status
		switch {
		case s == StatusShutdown:
			result = ErrShutdown
		case result != nil:
			close(m.pauseStart)
			s = StatusPaused
		default:
			s = StatusReady
		}
		m.status <- s
	}()
	return waitTransition(ctx, done, &result)
}
