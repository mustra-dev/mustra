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

// A server that is killed gets no chance to write anything down. What had
// waited for a while is there all the same, and what is delivered at once never
// touches the database.
func TestIntegrationEventsSurviveACrash(t *testing.T) {
	every, long := waitingEvery, waitingLong
	waitingEvery, waitingLong = 20*time.Millisecond, 150*time.Millisecond
	s, st := provisioningTestServer(t)
	ctx := context.Background()
	if err := st.DeleteSetting(ctx, settingIntegrationsWaiting); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	up, got := true, []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev integrationEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		defer mu.Unlock()
		if !up {
			http.Error(w, "later", http.StatusServiceUnavailable)
			return
		}
		got = append(got, ev.Title)
	}))
	defer srv.Close()
	in := store.Integration{ID: idgen.New("int-"), Name: "crash", Kind: "webhook", Enabled: true, Events: []string{"alert"}, MinSeverity: "info",
		Config: map[string]string{"url": srv.URL}}
	if err := st.SaveIntegration(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteIntegration(ctx, in.ID) })
	setUp := func(v bool) { mu.Lock(); up = v; mu.Unlock() }
	stored := func() []string {
		t.Helper()
		raw, err := st.GetSetting(ctx, settingIntegrationsWaiting)
		if err != nil {
			t.Fatal(err)
		}
		var events map[string][]integrationEvent
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &events); err != nil {
				t.Fatal(err)
			}
		}
		titles := []string{}
		for _, ev := range events[in.ID] {
			titles = append(titles, ev.Title)
		}
		return titles
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: stored %v", what, stored())
			}
		}
	}
	delivered := func(titles ...string) func() bool {
		return func() bool { mu.Lock(); defer mu.Unlock(); return slices.Equal(got, titles) }
	}
	emit := func(title string) {
		s.emitEvent(integrationEvent{Type: "alert", Severity: "warning", Title: title})
	}

	s.integ.retryAfter = []time.Duration{400 * time.Millisecond, time.Hour}
	loops, kill := context.WithCancel(ctx)
	s.startIntegrations(loops)
	t.Cleanup(func() {
		kill()
		<-s.integ.stopped
		waitingEvery, waitingLong = every, long
		_ = st.DeleteSetting(ctx, settingIntegrationsWaiting)
	})
	emit("at once")
	until("delivery", delivered("at once"))
	time.Sleep(2 * waitingLong)
	if got := stored(); len(got) != 0 {
		t.Errorf("a delivered event was written down: %v", got)
	}
	setUp(false)
	emit("late")
	emit("behind it")
	until("writing down", func() bool { return slices.Equal(stored(), []string{"late", "behind it"}) })
	setUp(true)
	until("delivery", delivered("at once", "late", "behind it"))
	until("removal", func() bool { return len(stored()) == 0 })

	setUp(false)
	s.integ.waiting.add("int-gone", integrationEvent{Title: "x"}) // another's does not get in the way
	emit("kept")
	until("writing down", func() bool { return slices.Equal(stored(), []string{"kept"}) })
	// The first server is dead here: it is not asked to save anything.
	setUp(true)
	next, _ := provisioningTestServer(t)
	again, stop := context.WithCancel(ctx)
	next.startIntegrations(again)
	until("delivery by the next server", delivered("at once", "late", "behind it", "kept"))
	stop()
	<-next.integ.stopped
}
