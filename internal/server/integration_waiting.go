package server

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// Events wait in memory for their integration: behind one that is slow, or for
// up to eight minutes between the tries of one that is down. A server that
// stops writes them down and the next one delivers them. A server that is
// killed still loses them: writing every event down first would cost a
// database write for each, on the path of the action that raised it.

const (
	settingIntegrationsWaiting = "integrations.waiting"
	// integrationGrace is how long a delivery under way may still take when
	// the server stops. It has to end well within the ten seconds after which
	// Docker kills the server.
	integrationGrace = 4 * time.Second
)

// startIntegrations delivers what the previous server left, and then each
// event as it comes, until ctx ends. saveWaitingEvents is its counterpart.
func (s *Server) startIntegrations(ctx context.Context) {
	b := s.integrations()
	waiting, err := s.takeWaitingEvents(ctx)
	if err != nil {
		s.logger.Warn("reading the alerts that waited for delivery failed", "error", err)
	}
	b.left, b.stopped = map[string][]integrationEvent{}, make(chan struct{})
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
	b.leftMu.Lock()
	defer b.leftMu.Unlock()
	for more := true; more; {
		select {
		case ev := <-b.queue:
			for _, in := range list {
				if integrationWants(in, ev) {
					b.left[in.ID] = append(b.left[in.ID], ev)
				}
			}
		default:
			more = false
		}
	}
	count := 0
	for _, evs := range b.left {
		count += len(evs)
	}
	if count == 0 {
		return
	}
	raw, err := json.Marshal(b.left)
	if err == nil {
		err = s.store.SetSetting(ctx, settingIntegrationsWaiting, string(raw), "system")
	}
	if err != nil {
		s.logger.Error("alerts that waited for delivery to an integration are lost", "count", count, "error", err)
		return
	}
	s.logger.Info("alerts wait for the next start to be delivered", "count", count)
}

func (b *integrationBus) keep(id string, evs []integrationEvent) {
	b.leftMu.Lock()
	defer b.leftMu.Unlock()
	b.left[id] = append(b.left[id], evs...)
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
