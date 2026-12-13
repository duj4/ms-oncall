package smtpsrv

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"github.com/emersion/go-smtp"
	"github.com/target/goalert/internal/workgroup"
)

type lifetime struct {
	mu       sync.Mutex
	listener *acceptListener
	serving  sync.WaitGroup
	active   map[*trackedConn]struct{}
	stopping bool
	once     sync.Once
	err      error
	data     workgroup.Group
	logs     workgroup.Group
}

type trackedConn struct {
	net.Conn
	owner *lifetime
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.owner.mu.Lock()
	delete(c.owner.active, c)
	c.owner.mu.Unlock()
	return err
}

type acceptListener struct {
	net.Listener
	server *Server
	once   sync.Once
}

// Close is also called by go-smtp after our accept loop has drained.
func (l *acceptListener) Close() (err error) {
	l.once.Do(func() { err = l.Listener.Close() })
	return err
}

func (l *acceptListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	s := l.server
	s.mu.Lock()
	if s.stopping || (s.cfg.ShuttingDown != nil && s.cfg.ShuttingDown()) {
		s.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	// Implicit TLS has to remain a *tls.Conn for go-smtp. Its raw
	// connection was tracked before wrapping. STARTTLS wraps ours later.
	if _, ok := c.(*tls.Conn); !ok {
		c = s.trackLocked(c)
	}
	s.mu.Unlock()
	return c, nil
}

func (s *Server) trackLocked(c net.Conn) net.Conn {
	if s.active == nil {
		s.active = make(map[*trackedConn]struct{})
	}
	conn := &trackedConn{Conn: c, owner: &s.lifetime}
	s.active[conn] = struct{}{}
	return conn
}

type tlsSource struct {
	net.Listener
	server *Server
}

// BeforeTLS tracks the underlying socket of an implicit TLS listener.
func (s *Server) BeforeTLS(l net.Listener) net.Listener { return tlsSource{l, s} }

func (l tlsSource) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	s := l.server
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trackLocked(c), nil
}

// ServeSMTP owns one listener (possibly a multiplexed one).
func (s *Server) ServeSMTP(l net.Listener) error {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return nil
	}
	if s.listener != nil {
		s.mu.Unlock()
		return errors.New("SMTP server already started")
	}
	s.listener = &acceptListener{Listener: l, server: s}
	s.serving.Add(1)
	s.mu.Unlock()
	defer s.serving.Done()
	err := s.srv.Serve(s.listener)
	s.mu.Lock()
	stopping := s.stopping
	s.mu.Unlock()
	if errors.Is(err, net.ErrClosed) && (stopping || s.cfg.ShuttingDown != nil && s.cfg.ShuttingDown()) {
		return nil
	}
	return err
}

func (s *Server) interrupt() {
	s.mu.Lock()
	conns := make([]*trackedConn, 0, len(s.active))
	for c := range s.active {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// Shutdown owns the drain. The application's Manager bounds each caller's
// wait. Expiration interrupts network I/O but does not release the database.
func (s *Server) Shutdown(ctx context.Context) error {
	s.once.Do(func() {
		s.mu.Lock()
		s.stopping = true
		l := s.listener
		s.mu.Unlock()
		var closeErr error
		if l != nil {
			closeErr = l.Close()
		}
		// go-smtp adds to its connection group after Accept returns.
		// Do not call its one-shot Shutdown until every Add is complete.
		s.serving.Wait()
		interrupted := make(chan struct{})
		stop := context.AfterFunc(ctx, func() { defer close(interrupted); s.interrupt() })
		err := s.srv.Shutdown(context.WithoutCancel(ctx))
		if !stop() {
			<-interrupted
		}
		// The connection loop owns the BDAT pipe, including abort and
		// reset. Seal the application callbacks only after the protocol
		// stops, then drain any in-flight reports before releasing the sink.
		s.data.Stop()
		s.data.Wait()
		s.logs.Stop()
		s.logs.Wait()
		s.err = errors.Join(closeErr, err, ctx.Err())
	})
	return s.err
}

var _ smtp.Backend = (*Server)(nil)
