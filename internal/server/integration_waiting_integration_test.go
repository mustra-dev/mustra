package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// Alerts waiting for an integration that is down reach it after a restart of
// the server: once each, in order, and none that was delivered or refused.
func TestIntegrationEventsSurviveRestart(t *testing.T) {
	first, st := provisioningTestServer(t)
	ctx := context.Background()
	if err := st.DeleteSetting(ctx, settingIntegrationsWaiting); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	up := false
	got := map[string][]string{}
	reached := make(chan string, 20)
	slow := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev integrationEvent
		_ = json.Unmarshal(raw, &ev)
		mu.Lock()
		defer mu.Unlock()
		defer func() { reached <- r.URL.Path }()
		switch {
		case r.URL.Path == "/down" && !up:
			http.Error(w, "later", http.StatusServiceUnavailable)
			return
		case r.URL.Path == "/slow" && !up:
			reached <- "slow started"
			mu.Unlock()
			<-slow
			mu.Lock()
		}
		got[r.URL.Path] = append(got[r.URL.Path], ev.Title)
	}))
	defer srv.Close()
	for _, name := range []string{"down", "slow", "gone"} {
		in := store.Integration{ID: idgen.New("int-"), Name: name, Kind: "webhook", Enabled: true, Events: []string{"alert"}, MinSeverity: "info",
			Config: map[string]string{"url": srv.URL + "/" + name}}
		if err := st.SaveIntegration(ctx, in, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteIntegration(ctx, in.ID) })
	}
	wait := func(what string) {
		t.Helper()
		for {
			select {
			case p := <-reached:
				if p == what {
					return
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s was not reached", what)
			}
		}
	}

	first.integ.retryAfter = []time.Duration{time.Hour}
	loops, stop := context.WithCancel(ctx)
	first.startIntegrations(loops)
	first.emitEvent(integrationEvent{Type: "alert", Severity: "warning", Title: "one"})
	wait("slow started")
	first.emitEvent(integrationEvent{Type: "alert", Severity: "warning", Title: "two"})
	time.Sleep(100 * time.Millisecond) // for it to be handed on
	stop()
	close(slow)
	// What a consumer raises while the server stops counts too.
	<-first.integ.stopped
	first.emitEvent(integrationEvent{Type: "alert", Severity: "warning", Title: "three"})
	first.saveWaitingEvents(ctx)
	mu.Lock()
	up = true
	mu.Unlock()

	second, _ := provisioningTestServer(t)
	loops, stop = context.WithCancel(ctx)
	defer stop()
	second.startIntegrations(loops)
	want := []string{"one", "two", "three"}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		mu.Lock()
		down, slowly := slices.Clone(got["/down"]), slices.Clone(got["/slow"])
		mu.Unlock()
		if slices.Equal(down, want) && slices.Equal(slowly, want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivered %v and %v, want %v each", down, slowly, want)
		}
	}
	if raw, err := st.GetSetting(ctx, settingIntegrationsWaiting); err != nil || raw != "" {
		t.Errorf("the alerts are still stored: %q %v", raw, err)
	}
	stop()
	second.saveWaitingEvents(ctx)
	if raw, _ := st.GetSetting(ctx, settingIntegrationsWaiting); raw != "" {
		t.Errorf("delivered alerts were stored again: %s", raw)
	}
}
