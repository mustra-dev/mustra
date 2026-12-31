package nats

import (
	"strings"
	"testing"

	"github.com/nats-io/nats.go"
)

// The broker closes a connection for good over one command line that is too
// long, so no ID from a request may make one.
func TestSubjectsAreBounded(t *testing.T) {
	builders := map[string]func(string) string{
		"QOS": QOS, "QSite": QSite, "QAgent": QAgent, "RegisterAgent": RegisterAgent, "AgentHeartbeat": AgentHeartbeat, "AgentFacts": AgentFacts,
		"AgentSensor": func(id string) string { return AgentSensor("agt-1", id) }, "Cmd": Cmd, "PatchListQuery": PatchListQuery,
		"SelfService": SelfService, "Shell": Shell, "Result": Result, "ResultFrom": func(id string) string { return ResultFrom(id, "agt-1") },
		"AgentActionResult": AgentActionResult, "CustomSensors": CustomSensors, "Evidence": Evidence, "AgentFileEvents": AgentFileEvents,
		"AgentProcessEvents": AgentProcessEvents, "AgentRecorderEvents": AgentRecorderEvents, "TelemetryMetrics": TelemetryMetrics,
	}
	for name, build := range builders {
		if got := build(strings.Repeat("a", 20000)); got != "" {
			t.Errorf("%s builds a subject of %d bytes", name, len(got))
		}
		if got := build("agt-0123456789abcdef0123456789abcdef"); !strings.HasPrefix(got, "beacon.") {
			t.Errorf("%s of an ordinary ID: %q", name, got)
		}
	}
	// What the builders answer instead has to be refused before it is sent.
	if err := (&nats.Conn{}).Publish("", nil); err != nats.ErrBadSubject {
		t.Errorf("publishing on an empty subject: %v", err)
	}
}
