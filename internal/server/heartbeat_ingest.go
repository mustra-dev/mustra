package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Heartbeats are written together: everybody heard from in about a second,
// in one statement. One statement and commit per heartbeat is a thousand a
// second at 10,000 endpoints, on the one goroutine that takes them from the
// broker, and an endpoint whose heartbeat waits its turn for 30 seconds
// shows offline.

const (
	// heartbeatFlushEvery is the most a heartbeat waits to be written.
	// Agents send one every ten seconds and are offline after thirty.
	heartbeatFlushEvery = time.Second
	// heartbeatMaxHeld bounds the heartbeats taken from the broker and not
	// yet answered (the consumer's MaxAckPending, so the broker enforces
	// it). A batch is written early at a quarter of it, which is how a
	// backlog drains faster than one batch a second.
	heartbeatMaxHeld = 8000
	// heartbeatTimeout bounds one write. Its heartbeats are then handed
	// back, well inside the broker's ack wait.
	heartbeatTimeout = 10 * time.Second
	// heartbeatRetryDelay is the pause before a heartbeat that could not be
	// written is delivered again.
	heartbeatRetryDelay = 2 * time.Second
)

// heartbeatBatch is the agents heard from since the last write.
type heartbeatBatch struct {
	at   map[string]time.Time // the newest heartbeat of each
	msgs map[string][]jetstream.Msg
	n    int
}

func newHeartbeatBatch() *heartbeatBatch {
	return &heartbeatBatch{at: map[string]time.Time{}, msgs: map[string][]jetstream.Msg{}}
}

func (b *heartbeatBatch) add(id string, at time.Time, msg jetstream.Msg) {
	if have, ok := b.at[id]; !ok || at.After(have) {
		b.at[id] = at
	}
	b.msgs[id] = append(b.msgs[id], msg)
	b.n++
}

// heartbeatIngest is the running heartbeat consumer.
type heartbeatIngest struct {
	s       *Server
	consume jetstream.ConsumeContext
	mu      sync.Mutex
	batch   *heartbeatBatch
	full    chan struct{} // the batch is worth writing now
	stop    chan struct{}
	stopped chan struct{}
	once    sync.Once
}

// consumeHeartbeats starts a durable JetStream consumer over the agent
// stream, filtered to heartbeat subjects. Durable (not ephemeral) so a
// server restart resumes from where it left off instead of silently
// skipping heartbeats that arrived while it was down — the same
// no-data-loss guarantee the agent's bbolt buffer provides on its side.
func (s *Server) consumeHeartbeats(ctx context.Context) (*heartbeatIngest, error) {
	cons, err := s.js.CreateOrUpdateConsumer(ctx, bnats.AgentStreamName, jetstream.ConsumerConfig{
		Durable:       "server-heartbeat",
		FilterSubject: bnats.AgentHeartbeatWildcard(),
		AckPolicy:     jetstream.AckExplicitPolicy,
		MaxAckPending: heartbeatMaxHeld,
	})
	if err != nil {
		return nil, fmt.Errorf("create heartbeat consumer: %w", err)
	}
	h := newHeartbeatIngest(s)
	// Not cancelled with ctx: a stopping server writes what it holds.
	go h.loop(context.WithoutCancel(ctx), heartbeatFlushEvery)
	h.consume, err = cons.Consume(h.take)
	if err != nil {
		close(h.stop)
		return nil, err
	}
	context.AfterFunc(ctx, h.Stop)
	return h, nil
}

func newHeartbeatIngest(s *Server) *heartbeatIngest {
	return &heartbeatIngest{s: s, batch: newHeartbeatBatch(), full: make(chan struct{}, 1),
		stop: make(chan struct{}), stopped: make(chan struct{})}
}

// take validates one heartbeat and adds it to the batch.
func (h *heartbeatIngest) take(msg jetstream.Msg) {
	var hb proto.Heartbeat
	if err := json.Unmarshal(msg.Data(), &hb); err != nil {
		h.s.logger.Warn("discarding malformed heartbeat", "error", err)
		_ = msg.Term() // malformed payload will never parse; don't redeliver forever
		return
	}
	id, err := attributeFromSubject(msg.Subject(), hb.AgentID)
	if err != nil {
		h.s.logger.Warn("discarding misattributed heartbeat", "error", err)
		_ = msg.Term()
		return
	}
	// Every agent stamps its heartbeat. A zero time would set
	// last_heartbeat to year 1 and show the endpoint offline.
	if hb.Timestamp.IsZero() {
		h.s.logger.Warn("discarding heartbeat without a timestamp", "agent_id", id)
		_ = msg.Term()
		return
	}
	// Heard from when the broker took it, not when the endpoint's clock says:
	// with a slow clock it would be offline for as long as the clock is wrong.
	at := hb.Timestamp
	if meta, err := msg.Metadata(); err == nil && !meta.Timestamp.IsZero() {
		at = meta.Timestamp
	}
	h.mu.Lock()
	h.batch.add(id, at, msg)
	full := h.batch.n >= heartbeatMaxHeld/4
	h.mu.Unlock()
	if full {
		select {
		case h.full <- struct{}{}:
		default:
		}
	}
}

func (h *heartbeatIngest) loop(ctx context.Context, every time.Duration) {
	defer close(h.stopped)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-h.stop:
			h.flush(ctx)
			return
		case <-ticker.C:
		case <-h.full:
		}
		h.flush(ctx)
	}
}

// flush writes the batch and answers the broker for each heartbeat in it.
// None is acknowledged before it is stored.
func (h *heartbeatIngest) flush(ctx context.Context) {
	h.mu.Lock()
	b := h.batch
	h.batch = newHeartbeatBatch()
	h.mu.Unlock()
	if b.n == 0 {
		return
	}
	if h.write(ctx, b) > 0 {
		h.s.refreshAgentHub(ctx)
	}
}

// write returns how many agents were recorded.
func (h *heartbeatIngest) write(ctx context.Context, b *heartbeatBatch) int {
	wctx, cancel := context.WithTimeout(ctx, heartbeatTimeout)
	res, err := h.s.store.RecordHeartbeats(wctx, b.at)
	cancel()
	if err != nil && refusedForContent(err) && len(b.at) > 1 {
		// One of them is a value Postgres will not take. Each on its own,
		// so that it costs its own agent a heartbeat and nobody else's.
		recorded := 0
		for id, at := range b.at {
			recorded += h.write(ctx, &heartbeatBatch{at: map[string]time.Time{id: at}, msgs: map[string][]jetstream.Msg{id: b.msgs[id]}, n: len(b.msgs[id])})
		}
		return recorded
	}
	if err != nil {
		h.s.logger.Warn("record heartbeats failed", "error", err, "agents", len(b.at))
		for _, msgs := range b.msgs {
			h.retry(msgs)
		}
		return 0
	}
	for _, id := range res.Unknown {
		// An endpoint whose row was expired while it was away heartbeats
		// against nothing. Retrying that repeats a warning for a condition
		// the agent's next facts publish repairs on its own, so it is
		// dropped quietly.
		h.s.logger.Debug("heartbeat from an agent with no row; waiting for its facts", "agent_id", id)
		for _, msg := range b.msgs[id] {
			_ = msg.Term()
		}
		delete(b.msgs, id)
	}
	for _, id := range res.Busy {
		h.retry(b.msgs[id])
		delete(b.msgs, id)
	}
	for _, msgs := range b.msgs {
		for _, msg := range msgs {
			_ = msg.Ack()
		}
	}
	return res.Recorded
}

// retry has heartbeats delivered again, or drops them once they have been
// tried enough: by then the agent has sent newer ones.
func (h *heartbeatIngest) retry(msgs []jetstream.Msg) {
	for _, msg := range msgs {
		if meta, err := msg.Metadata(); err == nil && meta.NumDelivered >= maxRedeliveries {
			h.s.logger.Debug("dropping a heartbeat after repeated failures", "subject", msg.Subject(), "deliveries", meta.NumDelivered)
			_ = msg.Term()
			continue
		}
		_ = msg.NakWithDelay(heartbeatRetryDelay)
	}
}

// Stop takes what the client has already received, writes it and returns
// once that is done. Later calls wait for the first.
func (h *heartbeatIngest) Stop() {
	h.once.Do(func() {
		closed := h.consume.Closed()
		h.consume.Drain()
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
		}
		close(h.stop)
		<-h.stopped
		// Acks are buffered by the client, which is closed soon after.
		if err := h.s.nc.FlushTimeout(2 * time.Second); err != nil {
			h.s.logger.Warn("acknowledging the last heartbeats failed; they are delivered again", "error", err)
		}
	})
}
