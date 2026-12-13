package sqlutil

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgxlisten"
	"github.com/target/goalert/util/log"
)

// Listener will listen for NOTIFY commands on a set of channels.
type Listener struct {
	l        *pgxlisten.Listener
	cancel   context.CancelCauseFunc
	handlers map[string]struct{}

	mx        sync.Mutex
	changed   chan struct{}
	paused    bool
	listening bool
	listenCtx context.Context
	shutdown  bool
	ready     bool
	remaining int
	done      chan struct{}
}

// NewListener will create and initialize a Listener which will automatically reconnect and listen to the provided channels when running.
func NewListener(p *pgxpool.Pool) *Listener {
	l := &Listener{
		cancel:   func(error) {},
		changed:  make(chan struct{}),
		handlers: make(map[string]struct{}),
	}
	l.l = &pgxlisten.Listener{
		Connect: func(ctx context.Context) (*pgx.Conn, error) {
			l.mx.Lock()
			l.remaining = len(l.handlers)
			l.mx.Unlock()
			// The listener connection is exclusive and is never returned to the pool.
			return pgx.ConnectConfig(ctx, p.Config().ConnConfig)
		},
		LogError: func(ctx context.Context, err error) {
			l.mx.Lock()
			l.ready = false
			l.signalLocked()
			current := l.listenCtx == ctx
			l.mx.Unlock()
			// pgxlisten reports registration and reads synchronously
			// on the dedicated connection with one wrapper. Handler failures
			// are logged separately in Handle, never classified here.
			if current && l.canceledListen(ctx, err) {
				log.Logf(log.WithField(ctx, "error", err), "Database listener stopped.")
				return
			}
			log.Log(ctx, err)
		},
	}
	return l
}

func (l *Listener) canceledListen(ctx context.Context, err error) bool {
	if ctx.Err() != context.Canceled || context.Cause(ctx) != context.Canceled {
		return false
	}
	inner := errors.Unwrap(err)
	if inner == nil || (inner != context.Canceled && !CanceledBeforeSend(inner)) {
		return false
	}
	if err.Error() == "waiting for notification: "+inner.Error() {
		return true
	}
	if !CanceledBeforeSend(inner) {
		return false
	}
	// Channels are fixed before Run. Registration is only classified
	// when pgx confirms that PostgreSQL never received the command.
	for channel := range l.handlers {
		if err.Error() == fmt.Sprintf("listen %q: %v", channel, inner) {
			return true
		}
	}
	return false
}

type listenerHandler struct {
	notify     pgxlisten.HandlerFunc
	registered func(context.Context)
}

func (h listenerHandler) HandleNotification(ctx context.Context, n *pgconn.Notification, conn *pgx.Conn) error {
	return h.notify(ctx, n, conn)
}

func (h listenerHandler) HandleBacklog(ctx context.Context, _ string, _ *pgx.Conn) error {
	h.registered(ctx)
	return nil
}

// Handle registers a channel before Run.
func (l *Listener) Handle(channel string, fn func(context.Context, string) error) {
	l.handlers[channel] = struct{}{}
	l.l.Handle(channel, listenerHandler{
		notify: func(ctx context.Context, n *pgconn.Notification, _ *pgx.Conn) error {
			if err := fn(ctx, n.Payload); err != nil {
				log.Log(ctx, fmt.Errorf("handle %s notification: %w", channel, err))
			}
			return nil
		},
		registered: func(ctx context.Context) {
			l.mx.Lock()
			defer l.mx.Unlock()
			l.remaining--
			if l.remaining == 0 && ctx.Err() == nil && !l.paused {
				l.ready = true
				l.signalLocked()
			}
		},
	})
}

func (l *Listener) signalLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}

// Run listens and owns the connection until Shutdown or cancellation.
func (l *Listener) Run(ctx context.Context) {
	l.mx.Lock()
	if l.shutdown || l.done != nil {
		l.mx.Unlock()
		return
	}
	l.done = make(chan struct{})
	defer func() {
		l.mx.Lock()
		defer l.mx.Unlock()
		close(l.done)
		l.signalLocked()
	}()
	for !l.shutdown && ctx.Err() == nil {
		if l.paused {
			changed := l.changed
			l.mx.Unlock()
			select {
			case <-ctx.Done():
			case <-changed:
			}
			l.mx.Lock()
			continue
		}
		listenCtx, cancel := context.WithCancelCause(ctx)
		l.cancel = cancel
		l.listening = true
		l.listenCtx = listenCtx
		l.mx.Unlock()

		err := l.l.Listen(listenCtx)

		l.mx.Lock()
		l.listening = false
		l.listenCtx = nil
		l.ready = false
		l.signalLocked()
		canceled := listenCtx.Err() != nil
		cancel(nil)
		if !canceled {
			l.mx.Unlock()
			log.Log(ctx, err)
			return
		}
	}
	l.mx.Unlock()
}

// Start resumes the Run owner and waits until it has registered all LISTENs.
func (l *Listener) Start(ctx context.Context) error {
	l.mx.Lock()
	defer l.mx.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if l.paused {
		l.paused = false
		l.signalLocked()
	}
	for {
		select {
		case <-l.done:
			return errors.New("event listener stopped")
		default:
		}
		if l.shutdown {
			return errors.New("event listener shutting down")
		}
		if l.ready {
			return nil
		}

		changed := l.changed
		l.mx.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		l.mx.Lock()
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// Stop requests a pause and waits for the connection to stop. A timed-out
// waiter leaves the pause request in place until Start or Shutdown.
func (l *Listener) Stop(ctx context.Context) error {
	l.mx.Lock()
	defer l.mx.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	l.paused = true
	l.ready = false
	l.cancel(nil)
	for l.listening {
		changed := l.changed
		l.mx.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		l.mx.Lock()
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// Shutdown cancels listening and waits for the Run owner to exit.
func (l *Listener) Shutdown(ctx context.Context) error {
	l.mx.Lock()
	l.shutdown = true
	l.cancel(nil)
	l.signalLocked()
	done := l.done
	l.mx.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
