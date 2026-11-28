package harness

import (
	"context"
	"net"
	"time"
)

type EmailServer interface {
	ExpectMessage(address string, keywords ...string)

	WaitAndAssert()
}

type emailServer struct {
	h *Harness

	mp *mailpit
}

func findOpenPorts(num int) ([]string, error) {
	var listeners []net.Listener
	for range num {
		ln, err := net.Listen("tcp", "localhost:0")
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return nil, err
		}
		listeners = append(listeners, ln)
	}

	var addrs []string
	for _, l := range listeners {
		addrs = append(addrs, l.Addr().String())
		l.Close()
	}

	return addrs, nil
}

func isListening(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func newEmailServer(ctx context.Context, h *Harness) *emailServer {
	mp := newMailpitContext(ctx, h.t)

	return &emailServer{
		h:  h,
		mp: mp,
	}
}
func (e *emailServer) Addr() string { return e.mp.smtpAddr }

func (h *Harness) Email(id string) string { return h.emailG.Get(id) }

func (h *Harness) SMTP() EmailServer { return h.email }

func (e *emailServer) ExpectMessage(address string, keywords ...string) {
	e.h.t.Helper()

	ctx, cancel := context.WithTimeout(e.h.workContext(), 15*time.Second)
	defer cancel()
	if pollUntil(ctx, 10*time.Millisecond, func() bool {
		return e.mp.readMessage(ctx, address, keywords...)
	}) {
		return
	}

	e.h.t.Error("expected to find email")
	e.h.t.Fatalf("timeout waiting for email; unread messages: %d", len(e.mp.UnreadMessages()))
}

type emailMessage struct {
	address []string
	body    string
}

func (e *emailServer) WaitAndAssert() {
	e.h.t.Helper()

	if count := len(e.mp.UnreadMessages()); count != 0 {
		e.h.t.Errorf("unexpected email messages: %d (details withheld)", count)
	}
}
