package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// Events that found the queue full were only counted in a metric.
func TestEventsLostToAFullQueueAreLogged(t *testing.T) {
	var log bytes.Buffer
	s := &Server{logger: slog.New(slog.NewTextHandler(&log, nil))}
	room := cap(s.integrations().queue)
	for range room {
		s.emitEvent(integrationEvent{Type: "alert"})
	}
	if log.Len() > 0 {
		t.Fatalf("logged before anything was lost: %s", &log)
	}
	for range 150 {
		s.emitEvent(integrationEvent{Type: "alert"})
	}
	if got := strings.Count(log.String(), "alerts are lost"); got != 2 {
		t.Errorf("150 lost events were logged %d times:\n%s", got, &log)
	}
}
