package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// An integration that is overloaded gets its events a little later and in
// order; one that hangs keeps nobody else waiting; one that refuses is not
// asked twice.
func TestIntegrationLanes(t *testing.T) {
	s, st := provisioningTestServer(t)
	s.integ.retryAfter = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	hang := make(chan struct{})
	var mu sync.Mutex
	calls := map[string]int{}
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls[r.URL.Path]++
		n := calls[r.URL.Path]
		mu.Unlock()
		switch r.URL.Path {
		case "/hangs":
			<-hang
		case "/refuses":
			http.Error(w, "no", http.StatusBadRequest)
		case "/busy":
			if n < 3 {
				http.Error(w, "later", http.StatusServiceUnavailable)
				return
			}
			mu.Lock()
			for _, title := range []string{"first", "second"} {
				if strings.Contains(string(raw), title) {
					got = append(got, title)
				}
			}
			mu.Unlock()
		}
	}))
	for _, name := range []string{"hangs", "refuses", "busy"} {
		in := store.Integration{ID: idgen.New("int-"), Name: name, Kind: "webhook", Enabled: true, Events: []string{"alert"}, MinSeverity: "info",
			Config: map[string]string{"url": srv.URL + "/" + name}}
		if err := st.SaveIntegration(ctx, in, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteIntegration(context.Background(), in.ID) })
	}
	done := make(chan struct{})
	go func() { defer close(done); s.integrationLoop(ctx) }()
	t.Cleanup(func() {
		cancel()
		close(hang)
		srv.Close()
		<-done
	})
	s.emitEvent(integrationEvent{Type: "alert", Severity: "warning", Title: "first"})
	s.emitEvent(integrationEvent{Type: "alert", Severity: "warning", Title: "second"})
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		ok := len(got) == 2 && calls["/refuses"] == 2
		state := strings.Join(got, ",")
		mu.Unlock()
		if ok {
			if state != "first,second" {
				t.Errorf("order: %s", state)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivered %q, calls %v", state, calls)
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls["/refuses"] != 2 || calls["/busy"] != 4 {
		t.Errorf("calls %v", calls)
	}
}
