package resolver

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestInflightDoCancelsWorkWhenLastWaiterAbandons(t *testing.T) {
	var g inflightGroup
	var started int32
	var cancelled int32

	blocker := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := g.Do(ctx, "k", time.Second, func(workCtx context.Context) (*CachedEntityStatement, error) {
			atomic.StoreInt32(&started, 1)
			select {
			case <-blocker:
				return &CachedEntityStatement{EntityID: "x"}, nil
			case <-workCtx.Done():
				atomic.StoreInt32(&cancelled, 1)
				return nil, workCtx.Err()
			}
		})
		if err == nil {
			t.Error("expected waiter error after cancel")
		}
	}()

	deadline := time.Now().Add(time.Second)
	for atomic.LoadInt32(&started) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if atomic.LoadInt32(&started) == 0 {
		t.Fatal("work did not start")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("waiter did not return after cancel")
	}

	deadline = time.Now().Add(time.Second)
	for atomic.LoadInt32(&cancelled) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if atomic.LoadInt32(&cancelled) == 0 {
		close(blocker)
		t.Fatal("abandoned work was not cancelled")
	}
	close(blocker)
}

func TestInflightDoSharedWaiterKeepsWorkAlive(t *testing.T) {
	var g inflightGroup
	release := make(chan struct{})

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2 := context.Background()

	errCh := make(chan error, 2)
	go func() {
		_, err := g.Do(ctx1, "shared", time.Second, func(workCtx context.Context) (*CachedEntityStatement, error) {
			select {
			case <-release:
				return &CachedEntityStatement{EntityID: "ok"}, nil
			case <-workCtx.Done():
				return nil, workCtx.Err()
			}
		})
		errCh <- err
	}()

	time.Sleep(20 * time.Millisecond)
	go func() {
		_, err := g.Do(ctx2, "shared", time.Second, func(context.Context) (*CachedEntityStatement, error) {
			t.Error("second waiter must not start a new resolve")
			return nil, context.Canceled
		})
		errCh <- err
	}()

	time.Sleep(20 * time.Millisecond)
	cancel1() // first waiter abandons; second still waiting
	time.Sleep(20 * time.Millisecond)
	close(release)

	var sawNil, sawCancel bool
	for i := 0; i < 2; i++ {
		err := <-errCh
		if err == nil {
			sawNil = true
		} else if err == context.Canceled {
			sawCancel = true
		}
	}
	if !sawNil || !sawCancel {
		t.Fatalf("expected one success and one cancel, got success=%v cancel=%v", sawNil, sawCancel)
	}
}
