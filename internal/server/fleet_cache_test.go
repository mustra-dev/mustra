package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Callers that arrive while a computation runs share the next one, which
// starts after they asked: they cannot be given an answer from before a
// change they already know about.
func TestSharedViewSharesOneComputation(t *testing.T) {
	var v sharedView[int64]
	var state, runs atomic.Int64
	release := make(chan struct{})
	compute := func(context.Context) (int64, error) {
		saw := state.Load()
		if runs.Add(1) == 1 {
			<-release
		}
		return saw, nil
	}
	first := make(chan int64, 1)
	go func() { n, _ := v.get(context.Background(), "", 0, compute); first <- n }()
	eventually(t, "the first computation", func() bool { return runs.Load() == 1 })

	state.Store(1)
	const viewers = 20
	var waiting, wg sync.WaitGroup
	waiting.Add(viewers)
	for range viewers {
		wg.Go(func() {
			waiting.Done()
			if n, err := v.get(context.Background(), "", 0, compute); err != nil || n != 1 {
				t.Errorf("got %d, %v: the change made before asking is missing", n, err)
			}
		})
	}
	waiting.Wait()
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := <-first; n != 0 {
		t.Errorf("the first caller got %d", n)
	}
	if n := runs.Load(); n != 2 {
		t.Errorf("%d computations for %d callers, want 2", n, viewers+1)
	}
	eventually(t, "the key to be forgotten", func() bool { v.mu.Lock(); defer v.mu.Unlock(); return len(v.keys) == 0 })
}

func TestSharedViewMaxAge(t *testing.T) {
	var v sharedView[int64]
	var runs atomic.Int64
	compute := func(context.Context) (int64, error) { return runs.Add(1), nil }
	get := func(key string) int64 {
		n, err := v.get(context.Background(), key, 200*time.Millisecond, compute)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if a, b := get("q1"), get("q1"); a != 1 || b != 1 {
		t.Errorf("got %d and %d within the max age, want the same answer", a, b)
	}
	if n := get("q2"); n != 2 {
		t.Errorf("another key got %d", n)
	}
	time.Sleep(250 * time.Millisecond)
	if n := get("q1"); n != 3 {
		t.Errorf("got %d after the max age, want a new answer", n)
	}
	eventually(t, "the keys to be forgotten", func() bool { v.mu.Lock(); defer v.mu.Unlock(); return len(v.keys) == 0 })
}

type viewerKey struct{}

// A failure is nobody's answer but theirs who asked, a panic does not end
// the server, a caller who leaves does not cancel it for the others, and
// what is computed cannot depend on who started it.
func TestSharedViewFailuresAndContext(t *testing.T) {
	var v sharedView[int]
	ctx := context.WithValue(context.Background(), viewerKey{}, "ada")
	calls := 0
	failing := func(context.Context) (int, error) { calls++; return 0, errors.New("down") }
	for range 2 {
		if _, err := v.get(ctx, "", time.Minute, failing); err == nil {
			t.Error("no error")
		}
	}
	if calls != 2 {
		t.Errorf("%d calls: a failure must be tried again, not kept", calls)
	}
	if _, err := v.get(ctx, "", 0, func(context.Context) (int, error) { panic("boom") }); err == nil {
		t.Error("a panic was not reported")
	}
	gone, leave := context.WithCancel(ctx)
	started, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := v.get(gone, "", time.Minute, func(ctx context.Context) (int, error) {
			close(started)
			<-release
			if ctx.Value(viewerKey{}) != nil {
				return 0, errors.New("the computation can see who asked")
			}
			return 7, ctx.Err()
		})
		result <- err
	}()
	<-started
	leave()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller who left got %v", err)
	}
	close(release)
	if n, err := v.get(ctx, "", time.Minute, failing); n != 7 || err != nil {
		t.Errorf("got %d, %v: want the computation the other caller left behind", n, err)
	}
}
