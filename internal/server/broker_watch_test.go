package server

import (
	"testing"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
)

// A broker that comes back without the stream or a consumer delivers nothing
// and reports nothing, so the server notices by itself.
func TestALostStreamIsNoticed(t *testing.T) {
	s, _ := sensorIngestFixture(t, 0)
	ctx := t.Context()
	c, err := s.consumeSensors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	names := []string{"server-sensors"}
	if err := s.lostFromBroker(ctx, names); err != nil {
		t.Fatalf("nothing is missing, but: %v", err)
	}
	if err := s.js.DeleteConsumer(ctx, bnats.AgentStreamName, "server-sensors"); err != nil {
		t.Fatal(err)
	}
	if err := s.lostFromBroker(ctx, names); err == nil {
		t.Error("a lost consumer was not noticed")
	}
	if err := s.js.DeleteStream(ctx, bnats.AgentStreamName); err != nil {
		t.Fatal(err)
	}
	lost := make(chan error, 1)
	go s.brokerWatchLoop(ctx, names, 10*time.Millisecond, func(err error) { lost <- err })
	select {
	case err := <-lost:
		t.Log(err)
	case <-time.After(10 * time.Second):
		t.Error("a lost stream was not noticed")
	}
	// A broker that cannot be asked is not one that lost something.
	s.nc.Close()
	if err := s.lostFromBroker(ctx, names); err != nil {
		t.Errorf("without a connection: %v", err)
	}
}
