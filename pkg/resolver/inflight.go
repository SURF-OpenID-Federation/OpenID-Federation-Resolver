package resolver

import (
	"context"
	"sync"
	"time"
)

// inflightGroup coalesces concurrent identical lookups so one outbound
// resolve is shared by all waiters (request stampede).
type inflightGroup struct {
	mu sync.Mutex
	m  map[string]*inflightCall
}

type inflightCall struct {
	done    chan struct{}
	val     *CachedEntityStatement
	err     error
	waiters int
	cancel  context.CancelFunc
}

func (c *inflightCall) wait(ctx context.Context) (*CachedEntityStatement, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return c.val, c.err
	}
}

func resolveWorkContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	// Detach from the caller's request context so a single cancelled waiter
	// does not abort work still needed by other waiters. Abandonment of the
	// *last* waiter cancels this context via releaseWaiter.
	return context.WithTimeout(context.Background(), timeout)
}

func (g *inflightGroup) len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.m)
}

func (g *inflightGroup) releaseWaiter(key string, c *inflightCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c.waiters--
	if c.waiters > 0 || c.cancel == nil {
		return
	}
	// Last waiter left before work finished — stop outbound federation fetches
	// so abandoned resolves cannot hit a conformance suite TA after FINISHED.
	select {
	case <-c.done:
	default:
		c.cancel()
	}
}

func (g *inflightGroup) Do(ctx context.Context, key string, timeout time.Duration, fn func(context.Context) (*CachedEntityStatement, error)) (*CachedEntityStatement, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*inflightCall)
	}
	if c, ok := g.m[key]; ok {
		c.waiters++
		g.mu.Unlock()
		defer g.releaseWaiter(key, c)
		return c.wait(ctx)
	}
	c := &inflightCall{done: make(chan struct{}), waiters: 1}
	g.m[key] = c
	workCtx, cancel := resolveWorkContext(timeout)
	c.cancel = cancel
	g.mu.Unlock()

	go func() {
		defer cancel()
		c.val, c.err = fn(workCtx)
		close(c.done)
		g.mu.Lock()
		delete(g.m, key)
		g.mu.Unlock()
	}()

	defer g.releaseWaiter(key, c)
	return c.wait(ctx)
}
