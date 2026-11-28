package app

import (
	"context"
	"net"
)

// listenStatus accepts status probes and keeps their connections open until
// the owning app closes the listener.
func listenStatus(ctx context.Context, addr string) (func(), error) {
	if addr == "" {
		return nil, nil
	}
	lc := net.ListenConfig{}
	l, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var conns []net.Conn
		defer func() {
			for _, c := range conns {
				_ = c.Close()
			}
		}()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns = append(conns, c)
		}
	}()
	return func() {
		_ = l.Close()
		<-done
	}, nil
}
