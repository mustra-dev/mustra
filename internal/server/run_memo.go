package server

import (
	"context"
	"sync"
	"time"
)

// runMemo keeps what is the same for every endpoint of a run while the run
// goes over them one by one. Who is in a dynamic group and what the fleet
// has pending each take reading every endpoint; asked again for each of
// 5,000 endpoints, a run took hours to start.
type runMemo struct {
	mu   sync.Mutex
	kept map[string]runAnswer
}

type runAnswer struct {
	value any // shared, so read and never written
	at    time.Time
}

// runMemoAge is as old as an answer may get, the same as for maintenance
// windows: a run can go on for long, and groups change meanwhile.
const runMemoAge = 30 * time.Second

type runMemoKey struct{}

func withRunMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, runMemoKey{}, &runMemo{kept: map[string]runAnswer{}})
}

// memoized is compute's answer, from the memo ctx carries if there is one.
// compute must not ask the memo for anything itself.
func memoized[T any](ctx context.Context, key string, compute func() (T, error)) (T, error) {
	m, ok := ctx.Value(runMemoKey{}).(*runMemo)
	if !ok {
		return compute()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.kept[key]; ok && time.Since(a.at) < runMemoAge {
		return a.value.(T), nil
	}
	at := time.Now()
	v, err := compute()
	if err != nil {
		return v, err // not kept: the next endpoint asks again
	}
	m.kept[key] = runAnswer{value: v, at: at}
	return v, nil
}
