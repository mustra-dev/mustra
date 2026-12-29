package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A fleet answering a live query must not cost one full snapshot per
// answer — but the stream must still end on the snapshot holding every
// answer, even though the hub drops notifications a slow stream has not
// read yet.
func TestStreamQuerySnapshotsBoundedAndComplete(t *testing.T) {
	aq := &activeQuery{ID: "q-test", Expected: 2000, responded: map[string]bool{}, hub: newHub()}
	ch := aq.hub.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var sends []int
	done := make(chan struct{})
	go func() {
		defer close(done)
		streamQueryUpdates(ctx, ch, 20*time.Millisecond, func() any { return aq.snapshot() }, func(payload []byte) {
			var snap querySnapshot
			if err := json.Unmarshal(payload, &snap); err != nil {
				t.Error(err)
			}
			mu.Lock()
			sends = append(sends, snap.Responded)
			mu.Unlock()
		})
	}()

	for i := range aq.Expected {
		id := fmt.Sprintf("agt-%032x", i)
		aq.mu.Lock()
		aq.responded[id] = true
		aq.results = append(aq.results, proto.QueryResult{QueryID: aq.ID, AgentID: id})
		aq.mu.Unlock()
		aq.hub.Publish(nil)
		if i%100 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(sends) > 0 && sends[len(sends)-1] == aq.Expected
	})
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(sends) > 50 {
		t.Errorf("%d answers produced %d snapshots; want a handful", aq.Expected, len(sends))
	}
	for i := 1; i < len(sends); i++ {
		if sends[i] < sends[i-1] {
			t.Errorf("snapshot %d went backwards: %v", i, sends)
		}
	}
}

// With ?changes=1 every answer is sent exactly once, in order, and each
// message says how many came before it.
func TestQueryStreamChanges(t *testing.T) {
	aq := &activeQuery{ID: "q-test", Expected: 3, responded: map[string]bool{}, hub: newHub()}
	answer := func(id string) {
		aq.mu.Lock()
		aq.results = append(aq.results, proto.QueryResult{QueryID: aq.ID, AgentID: id})
		aq.mu.Unlock()
		aq.hub.Publish(nil)
	}
	s := &Server{queryMgr: &queryManager{active: map[string]*activeQuery{aq.ID: aq}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/query/{id}/stream", s.handleQueryStream)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	answer("a")
	resp, err := srv.Client().Get(srv.URL + "/api/query/q-test/stream?changes=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	next := func() (m queryChanges) {
		t.Helper()
		for sc.Scan() {
			if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				if err := json.Unmarshal([]byte(data), &m); err != nil {
					t.Fatal(err)
				}
				return m
			}
		}
		t.Fatal("the stream ended")
		return m
	}
	if m := next(); m.From != 0 || m.Responded != 1 || len(m.Results) != 1 || m.Results[0].AgentID != "a" {
		t.Fatalf("first message %+v", m)
	}
	answer("b")
	answer("c")
	var got []string
	for len(got) < 2 {
		m := next()
		if m.From != 1+len(got) || m.Expected != 3 {
			t.Fatalf("message %+v after %v", m, got)
		}
		for _, r := range m.Results {
			got = append(got, r.AgentID)
		}
	}
	if strings.Join(got, "") != "bc" {
		t.Fatalf("got %v", got)
	}
}
