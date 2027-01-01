package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	bnats "github.com/mustra-dev/mustra/internal/nats"
)

// brokerWatchEvery is how often the server looks whether the broker still has
// what it reads from.
const brokerWatchEvery = 20 * time.Second

// durableConsumers are the consumers Run creates, by their name at the broker.
var durableConsumers = []string{"server-heartbeat", "server-facts", "server-sensors", "server-action-results",
	"server-file-events", "server-process-events", "server-recorder-events"}

// brokerWatchLoop calls lost when the stream or one of the consumers is gone:
// the broker started with an empty or damaged store. The client goes on asking
// for messages that never come and says nothing, so every endpoint would go
// offline until somebody restarted the server, whose start creates them.
//
// Twice in a row, so that one odd answer does not end the server.
func (s *Server) brokerWatchLoop(ctx context.Context, consumers []string, every time.Duration, lost func(error)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	missed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := s.lostFromBroker(ctx, consumers)
		if err != nil && missed {
			lost(err)
			return
		}
		missed = err != nil
	}
}

// lostFromBroker says what the broker no longer has. Not being able to ask is
// no answer: the connection comes back by itself, and brings everything back.
func (s *Server) lostFromBroker(ctx context.Context, consumers []string) error {
	ctx, cancel := context.WithTimeout(ctx, bnats.APITimeout)
	defer cancel()
	for _, name := range consumers {
		_, err := s.js.Consumer(ctx, bnats.AgentStreamName, name)
		if errors.Is(err, jetstream.ErrStreamNotFound) || errors.Is(err, jetstream.ErrConsumerNotFound) {
			return fmt.Errorf("the message broker lost the consumer %s: %w", name, err)
		}
		if err != nil {
			return nil
		}
	}
	return nil
}
