package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// Events wait in memory for their integration: behind one that is slow, or for
// up to eight minutes between the tries of one that is down. A server that
// stops writes them down and the next one delivers them. In case it is killed,
// those that have waited for a while are written down as they wait. One that is
// delivered at once, as nearly all are, never is: that would cost a database
// write for each, on the path of the action that raised it.
//
// So a crash loses at most the last seconds, and an event that got through just
// before one may be sent a second time.

const (
	settingIntegrationsWaiting = "integrations.waiting"
	// integrationGrace is how long a delivery under way may still take when
	// the server stops. It has to end well within the ten seconds after which
	// Docker kills the server.
	integrationGrace = 4 * time.Second
)

// waitingEvery is how often what waits is looked at, and waitingLong how long
// an event has to have waited to be written down. Variables for tests.
var (
	waitingEvery = 5 * time.Second
	waitingLong  = 10 * time.Second
)

type waitingEvent struct {
	ev    integrationEvent
	since time.Time
}

// waitingEvents are the events not yet delivered, by integration, in order.
type waitingEvents struct {
	mu      sync.Mutex
	events  map[string][]waitingEvent
	changes int // counts them, to tell whether what is stored is still right
}

func (w *waitingEvents) add(id string, evs ...integrationEvent) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.events == nil {
		w.events = map[string][]waitingEvent{}
	}
	for _, ev := range evs {
		w.events[id] = append(w.events[id], waitingEvent{ev, time.Now()})
	}
	w.changes++
}

// done takes away the first event of an integration, undo the last.
func (w *waitingEvents) done(id string) { w.remove(id, true) }
func (w *waitingEvents) undo(id string) { w.remove(id, false) }

func (w *waitingEvents) remove(id string, first bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	evs := w.events[id]
	switch {
	case len(evs) <= 1:
		delete(w.events, id)
	case first:
		w.events[id] = evs[1:]
	default:
		w.events[id] = evs[:len(evs)-1]
	}
	w.changes++
}

// most is how many events wait for the integration with the most of them.
func (w *waitingEvents) most() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, evs := range w.events {
		n = max(n, len(evs))
	}
	return n
}

// state is how many events wait, the count of changes, and whether an event has
// waited for long.
func (w *waitingEvents) state() (count, changes int, long bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, evs := range w.events {
		count += len(evs)
		long = long || time.Since(evs[0].since) >= waitingLong
	}
	return count, w.changes, long
}

func (w *waitingEvents) all() map[string][]integrationEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	all := make(map[string][]integrationEvent, len(w.events))
	for id, evs := range w.events {
		for _, e := range evs {
			all[id] = append(all[id], e.ev)
		}
	}
	return all
}

// keepWaitingEvents writes down what has waited for long, until ctx ends, and
// removes it again once nothing does.
func (s *Server) keepWaitingEvents(ctx context.Context) {
	tick := time.NewTicker(waitingEvery)
	defer tick.Stop()
	w := &s.integrations().waiting
	stored, at := false, 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		_, changes, long := w.state()
		if !stored && !long || stored && changes == at {
			continue
		}
		var err error
		if long {
			err = s.storeWaitingEvents(ctx)
		} else {
			err = s.store.DeleteSetting(ctx, settingIntegrationsWaiting)
		}
		if err != nil {
			if ctx.Err() == nil {
				s.logger.Warn("writing down the alerts that wait for delivery failed", "error", err)
			}
			continue
		}
		stored, at = long, changes
	}
}

func (s *Server) storeWaitingEvents(ctx context.Context) error {
	raw, err := json.Marshal(s.integrations().waiting.all())
	if err != nil {
		return err
	}
	return s.store.SetSetting(ctx, settingIntegrationsWaiting, string(raw), "system")
}

// startIntegrations delivers what the previous server left, and then each
// event as it comes, until ctx ends. saveWaitingEvents is its counterpart.
func (s *Server) startIntegrations(ctx context.Context) {
	b := s.integrations()
	waiting, err := s.takeWaitingEvents(ctx)
	if err != nil {
		s.logger.Warn("reading the alerts that waited for delivery failed", "error", err)
	}
	b.stopped = make(chan struct{})
	go func() {
		defer close(b.stopped)
		s.integrationLoop(ctx, waiting)
	}()
}

func (s *Server) takeWaitingEvents(ctx context.Context) (map[string][]integrationEvent, error) {
	raw, err := s.store.GetSetting(ctx, settingIntegrationsWaiting)
	if err != nil || raw == "" {
		return nil, err
	}
	// Removed before they are sent: a server that keeps dying at start must
	// not send the same alerts each time.
	if err := s.store.DeleteSetting(ctx, settingIntegrationsWaiting); err != nil {
		return nil, err
	}
	var waiting map[string][]integrationEvent
	if err := json.Unmarshal([]byte(raw), &waiting); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return waiting, nil
}

// saveWaitingEvents writes down what was not delivered. The context
// startIntegrations was given must have ended.
func (s *Server) saveWaitingEvents(ctx context.Context) {
	b := s.integrations()
	if b.stopped == nil {
		return // never started: what is stored is still the previous server's
	}
	select {
	case <-b.stopped:
	case <-time.After(integrationGrace + 2*time.Second):
	}
	list := s.cachedIntegrations(ctx)
	for more := true; more; {
		select {
		case ev := <-b.queue:
			for _, in := range list {
				if integrationWants(in, ev) {
					b.waiting.add(in.ID, ev)
				}
			}
		default:
			more = false
		}
	}
	count, _, _ := b.waiting.state()
	if count == 0 {
		// What was written down while it waited has been delivered since.
		if err := s.store.DeleteSetting(ctx, settingIntegrationsWaiting); err != nil {
			s.logger.Warn("removing alerts that were delivered failed; the next start sends them again", "error", err)
		}
		return
	}
	if err := s.storeWaitingEvents(ctx); err != nil {
		s.logger.Error("alerts that waited for delivery to an integration are lost", "count", count, "error", err)
		return
	}
	s.logger.Info("alerts wait for the next start to be delivered", "count", count)
}

// integrationWants reports whether an integration takes an event.
func integrationWants(in store.Integration, ev integrationEvent) bool {
	if !in.Enabled || in.Kind == "prometheus" || !containsString(in.Events, ev.Type) {
		return false
	}
	switch ev.Type {
	case "completed":
		if !completedWanted(in.Config[configCompletedActions], ev) {
			return false
		}
	case "expiry":
		// Expiry events are already chosen by their thresholds, so they
		// ignore the severity floor; an integration can narrow them further
		// to some thresholds.
		return expiryWanted(in.Config["expiry_days"], ev)
	}
	// A request waiting on somebody's decision reaches every channel taking
	// alerts, whatever its severity threshold.
	return len(ev.Actions) > 0 || severityRank[ev.Severity] >= severityRank[in.MinSeverity]
}
