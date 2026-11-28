package sqlutil

import (
	"context"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgxlisten"
	"github.com/target/goalert/util/log"
)

// Listener will listen for NOTIFY commands on a set of channels.
type Listener struct {
	l      *pgxlisten.Listener
	cancel context.CancelCauseFunc

	mx        sync.Mutex
	changed   chan struct{}
	paused    bool
	listening bool
	shutdown  bool
	done      chan struct{}
}

// NewListener will create and initialize a Listener which will automatically reconnect and listen to the provided channels when running.
func NewListener(p *pgxpool.Pool) *Listener {
	l := &Listener{
		l: &pgxlisten.Listener{
			Connect: func(ctx context.Context) (*pgx.Conn, error) {
				// We use the same connection config as the pool, but without the pool. This is because we can't reuse the same connection for both listening and querying.
				return pgx.ConnectConfig(ctx, p.Config().ConnConfig)
			},
			LogError: log.Log,
		},
		cancel:  func(error) {},
		changed: make(chan struct{}),
	}
	return l
}

// Handle will register a handler for a specific channel.
func (l *Listener) Handle(channel string, fn func(context.Context, string) error) {
	l.l.Handle(channel, pgxlisten.HandlerFunc(func(ctx context.Context, n *pgconn.Notification, conn *pgx.Conn) error {
		return fn(ctx, n.Payload)
	}))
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
	defer close(l.done)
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
		l.mx.Unlock()

		err := l.l.Listen(listenCtx)

		l.mx.Lock()
		l.listening = false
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

// Start enables reconnection and returns once the resume has been requested.
func (l *Listener) Start() {
	l.mx.Lock()
	defer l.mx.Unlock()
	l.paused = false
	l.signalLocked()
}

// Stop waits for the current connection to stop. On cancellation the pause is
// withdrawn, allowing Run to reconnect after the interrupted call returns.
func (l *Listener) Stop(ctx context.Context) error {
	l.mx.Lock()
	defer l.mx.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	l.paused = true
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
			l.paused = false
			l.signalLocked()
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
