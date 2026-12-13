// Package workgroup tracks callbacks that can race the end of their owner.
package workgroup

import (
	"context"
	"sync"
)

// Group admits work until Stop. An admitted call must defer Done.
type Group struct {
	mu      sync.Mutex
	stopped bool
	wg      sync.WaitGroup
}

func (g *Group) Begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return false
	}
	g.wg.Add(1)
	return true
}

func (g *Group) Done() { g.wg.Done() }

func (g *Group) Stop() {
	g.mu.Lock()
	g.stopped = true
	g.mu.Unlock()
}

func (g *Group) Stopped() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stopped
}

// Wait must follow Stop.
func (g *Group) Wait() { g.wg.Wait() }

type requestKey struct{}

// Request lets an admitted HTTP request retain ownership of a child task
// even when the protocol requires a response before the child returns.
func (g *Group) Request(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestKey{}, &g.wg)
}

// Go must be called by the parent before it returns. Its count is still
// positive, so registering a child is safe even after admission stops.
// The function chooses its own execution context (e.g. a clean audit context).
func Go(parent context.Context, fn func()) {
	if wg, ok := parent.Value(requestKey{}).(*sync.WaitGroup); ok {
		wg.Go(fn)
		return
	}
	go fn()
}
