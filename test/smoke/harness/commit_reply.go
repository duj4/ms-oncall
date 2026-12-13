package harness

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// CommitReplyTracer can hold the next socket read on one selected connection.
// It never alters the destination, the wire data or the returned error.
type CommitReplyTracer struct{ pgx.QueryTracer }

type heldRead struct {
	deadline chan struct{}
	release  chan struct{}
	once     sync.Once
}

type replyConn struct {
	net.Conn
	hold atomic.Pointer[heldRead]
}

func wrapReplyDial(dial pgconn.DialFunc) pgconn.DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &replyConn{Conn: conn}, nil
	}
}

// HoldCommitReply is called from TraceQueryStart before COMMIT. The signal
// confirms the pgx cancellation watcher applied a real expired deadline.
func HoldCommitReply(c *pgx.Conn) (deadline <-chan struct{}, release func(), err error) {
	conn, ok := c.PgConn().Conn().(*replyConn)
	h := &heldRead{deadline: make(chan struct{}), release: make(chan struct{})}
	if !ok || !conn.hold.CompareAndSwap(nil, h) {
		return nil, nil, errors.New("cannot arm commit reply")
	}
	return h.deadline, sync.OnceFunc(func() { close(h.release) }), nil
}

func (c *replyConn) Read(p []byte) (int, error) {
	if h := c.hold.Load(); h != nil {
		select {
		case <-h.release:
		case <-time.After(15 * time.Second):
			return 0, errors.New("commit reply barrier timed out")
		}
		c.hold.CompareAndSwap(h, nil)
	}
	return c.Conn.Read(p)
}

func (c *replyConn) SetDeadline(d time.Time) error {
	err := c.Conn.SetDeadline(d)
	if h := c.hold.Load(); h != nil && err == nil && !d.IsZero() && !d.After(time.Now()) {
		h.once.Do(func() { close(h.deadline) })
	}
	return err
}
