package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"
)

// The callout is answered off the subscription's single delivery goroutine
// so that a reconnect storm is decided in parallel — but never by more
// than the bound, since every decision holds a database connection.
func TestBoundedHandlerRunsInParallelWithinBound(t *testing.T) {
	const workers, msgs = 4, 32
	var inFlight, peak atomic.Int64
	// The first ones wait for each other, so that a slow machine cannot make
	// parallel work look serial.
	var arrived atomic.Int64
	all := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(msgs)
	h := boundedHandler(workers, func(*gonats.Msg) {
		defer wg.Done()
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		if arrived.Add(1) == workers {
			close(all)
		}
		select {
		case <-all:
		case <-time.After(10 * time.Second):
			t.Error("a message waited alone; they are not handled in parallel")
		}
		time.Sleep(time.Millisecond)
		inFlight.Add(-1)
	})
	for range msgs {
		h(&gonats.Msg{}) // delivered one at a time, as a subscription does
	}
	wg.Wait()
	if p := peak.Load(); p != workers {
		t.Errorf("peak concurrency %d, want exactly %d", p, workers)
	}
}
