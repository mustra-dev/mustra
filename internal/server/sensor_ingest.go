package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/nats.go/jetstream"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Sensor snapshots are ingested by several workers at once, each agent's in
// stream order.
//
// One goroutine was latency-bound: it spent nearly all of its time waiting
// for Postgres to commit one row, so a fleet of 5,000 starting together took
// two and a half minutes to drain. Agents do not depend on each other, but
// one agent's snapshots do: integrity is diffed against the previous one,
// a failing patch check carries its start time forward, and the newest
// snapshot has to be the one that stays. So each agent has a line of its
// own, and a line is worked by at most one worker at a time.

const (
	// sensorAckWait is how long the broker waits for an answer before it
	// delivers a snapshot again. Everything held here is reported as in
	// progress every sensorTouchEvery, so it only runs out for a server
	// that is gone (or has lost the broker for that long).
	sensorAckWait    = time.Minute
	sensorTouchEvery = sensorAckWait / 4
	// sensorMaxHeld bounds the snapshots taken from the broker and not yet
	// answered. It is the consumer's MaxAckPending, so the broker enforces
	// it and nothing waits, unreported, in the client's own buffer.
	sensorMaxHeld = 512
	// sensorMaxHeldBytes bounds their size: a payload may be up to 8 MB, so
	// the count alone would allow gigabytes.
	sensorMaxHeldBytes = 64 << 20
	// sensorRetryDelay is the pause before a failed snapshot is tried again.
	sensorRetryDelay = 2 * time.Second
	// sensorTimeout bounds one attempt at one snapshot. A statement stuck
	// behind a lock must cost its agent a retry, not a worker for good.
	sensorTimeout = 2 * time.Minute
	// sensorRetryHoldoff: after a snapshot was dropped for what it contains,
	// how long the same agent's further refused snapshots are dropped
	// without waiting. See ingestLine.noRetryUntil.
	sensorRetryHoldoff = time.Minute
	// sensorDrainGrace is how long a stopping server lets writes that have
	// started finish.
	sensorDrainGrace = 5 * time.Second
	// sensorBacklogWait is how long a starting server waits for what the one
	// before it had not answered. See ingestPool.awaitBacklog.
	sensorBacklogWait = 2 * time.Second
	// maxSensorWorkers caps the workers however large the pool is: past
	// this Postgres is the limit, not the waiting.
	maxSensorWorkers = 16
)

// sensorWorkers is how many snapshots are written at once for a pool of
// maxConns connections. A worker holds at most one connection at a time, so
// half the pool always remains for the console, the other consumers and the
// auth callout.
func sensorWorkers(maxConns int) int {
	return min(max(maxConns/2, 1), maxSensorWorkers)
}

// errDiscard marks a message that no retry can make acceptable. Whoever
// returns it has already logged why.
var errDiscard = errors.New("message discarded")

// refusedForContent reports whether err is Postgres refusing the data itself
// (a value it cannot store, a row that breaks a constraint, an endpoint with
// no row) rather than being unavailable.
func refusedForContent(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return strings.HasPrefix(pgErr.Code, "22") || strings.HasPrefix(pgErr.Code, "23")
	}
	return errors.Is(err, pgx.ErrNoRows)
}

// sentAt is when the endpoint's clock says it sent msg, or zero.
func sentAt(msg jetstream.Msg) time.Time {
	at, _ := time.Parse(time.RFC3339Nano, msg.Headers().Get(proto.SentAtHeader))
	return at
}

// madeAt turns the time written into a message, by the endpoint's clock, into
// one by the broker's. How long the message waited is the difference between
// two readings of the same clock, so it holds where that clock is wrong. Agents
// before 1.47.0 do not say when they sent it, and a slow clock then looks like
// a long wait; that nothing is made after it arrived holds for them too.
func madeAt(written, sent, arrived time.Time) time.Time {
	if arrived.IsZero() || written.IsZero() {
		return written
	}
	if !sent.IsZero() {
		return arrived.Add(-max(sent.Sub(written), 0))
	}
	if written.After(arrived) {
		return arrived
	}
	return written
}

// ingestItem is one message taken from the broker and not yet answered.
type ingestItem struct {
	// msg is guarded by the pool's lock: a redelivery replaces it.
	msg     jetstream.Msg
	key     string
	subject string
	data    []byte
	seq     uint64
	at      time.Time // when it entered the stream, by the broker's clock
	sentAt  time.Time // when it was sent, by the endpoint's; zero if not said
	// tries counts the attempts including the next one, across servers.
	tries   uint64
	touched time.Time
	running bool
}

// ingestLine is one key's messages in stream order.
type ingestLine struct {
	key    string
	queue  []*ingestItem
	busy   bool // a worker has its first message
	parked bool // waiting out a retry delay
	ready  bool // in the pool's ready list
	// noRetryUntil: until then a message refused for its content is dropped
	// at once. The messages behind a failing one wait for its retries, so an
	// endpoint whose every snapshot is refused (its row was removed) would
	// otherwise hold each of them for the full set of retries in turn, and a
	// few such endpoints would fill the pool and stop everybody else's.
	noRetryUntil time.Time
}

// ingestPool runs messages on a fixed number of workers, one at a time and
// in stream order per key.
type ingestPool struct {
	logger   *slog.Logger
	kind     string
	handle   func(ctx context.Context, it *ingestItem) error
	maxHeld  int
	maxBytes int
	delay    time.Duration
	holdoff  time.Duration

	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	stop    chan struct{} // ends the in-progress reports

	mu      sync.Mutex
	work    sync.Cond // a line became ready, or closing
	room    sync.Cond // something was answered, or closing
	held    map[uint64]*ingestItem
	bytes   int
	lines   map[string]*ingestLine
	ready   []*ingestLine
	backlog int // redeliveries to see before the workers begin
	closing bool
}

func newIngestPool(ctx context.Context, logger *slog.Logger, kind string, handle func(context.Context, *ingestItem) error) *ingestPool {
	p := &ingestPool{
		logger: logger, kind: kind, handle: handle,
		maxHeld: sensorMaxHeld, maxBytes: sensorMaxHeldBytes, delay: sensorRetryDelay, holdoff: sensorRetryHoldoff,
		stop: make(chan struct{}), held: map[uint64]*ingestItem{}, lines: map[string]*ingestLine{},
	}
	p.work.L, p.room.L = &p.mu, &p.mu
	// Not cancelled with ctx: a write under way when the server is told to
	// stop is finished, and drain decides when to give up on it.
	p.ctx, p.cancel = context.WithCancel(context.WithoutCancel(ctx))
	return p
}

func (p *ingestPool) start(workers int, touchEvery time.Duration) {
	for range workers {
		p.workers.Go(p.worker)
	}
	go p.touchLoop(touchEvery)
}

// awaitBacklog holds the workers back until n redelivered messages are here,
// for wait at most. The broker does not hand them over in stream order: one it
// was sending as the last server stopped goes ahead of the older ones that
// server gave back. Once all are here, each line has them in order.
func (p *ingestPool) awaitBacklog(n int, wait time.Duration) {
	if n <= 0 {
		return
	}
	p.mu.Lock()
	p.backlog = n
	p.mu.Unlock()
	time.AfterFunc(wait, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.begin()
	})
}

// begin lets the workers start on what awaitBacklog held. The lock is held.
func (p *ingestPool) begin() {
	p.backlog = 0
	p.work.Broadcast()
}

// submit takes a message from the broker. It is called from the consumer's
// one callback goroutine, and blocks it while the pool is full.
func (p *ingestPool) submit(key string, msg jetstream.Msg) {
	meta, err := msg.Metadata()
	if err != nil {
		p.logger.Warn("discarding a message without stream metadata", "kind", p.kind, "subject", msg.Subject(), "error", err)
		_ = msg.Term()
		return
	}
	it := &ingestItem{msg: msg, key: key, subject: msg.Subject(), data: msg.Data(), seq: meta.Sequence.Stream,
		at: meta.Timestamp, sentAt: sentAt(msg), tries: max(meta.NumDelivered, 1), touched: time.Now()}

	p.mu.Lock()
	defer p.mu.Unlock()
	if held, ok := p.held[it.seq]; ok {
		// Delivered again while still held: the broker did not hear from us
		// in time (a lost connection). Same message, so it keeps its place;
		// the answer goes to the newer delivery.
		held.msg, held.touched = msg, it.touched
		return
	}
	for !p.closing && len(p.held) > 0 && (len(p.held) >= p.maxHeld || p.bytes+len(it.data) > p.maxBytes) {
		if p.backlog > 0 {
			p.begin() // nothing is answered, and no room made, until they do
		}
		p.room.Wait()
	}
	p.held[it.seq] = it
	p.bytes += len(it.data)
	if p.closing {
		return // release hands it back
	}
	line := p.lines[key]
	if line == nil {
		line = &ingestLine{key: key}
		p.lines[key] = line
	}
	line.insert(it)
	p.schedule(line)
	if p.backlog > 0 && it.tries > 1 {
		if p.backlog--; p.backlog == 0 {
			p.begin()
		}
	}
}

// insert places it by stream position: a redelivered message goes ahead of
// newer ones that are still waiting.
func (l *ingestLine) insert(it *ingestItem) {
	i, _ := slices.BinarySearchFunc(l.queue, it.seq, func(q *ingestItem, seq uint64) int {
		if q.seq < seq {
			return -1
		}
		return 1
	})
	l.queue = slices.Insert(l.queue, i, it)
}

// schedule offers a line to the workers if it has something to do, and
// forgets it once there is nothing to remember. The lock is held.
func (p *ingestPool) schedule(l *ingestLine) {
	if l.busy || l.parked || l.ready {
		return
	}
	if len(l.queue) == 0 {
		if !time.Now().Before(l.noRetryUntil) {
			delete(p.lines, l.key)
		}
		return
	}
	l.ready = true
	p.ready = append(p.ready, l)
	p.work.Signal()
}

func (p *ingestPool) worker() {
	for {
		p.mu.Lock()
		for (len(p.ready) == 0 || p.backlog > 0) && !p.closing {
			p.work.Wait()
		}
		if p.closing {
			p.mu.Unlock()
			return
		}
		line := p.ready[0]
		p.ready[0] = nil
		p.ready = p.ready[1:]
		it := line.queue[0]
		line.queue = slices.Delete(line.queue, 0, 1)
		line.ready, line.busy, it.running = false, true, true
		p.mu.Unlock()

		ctx, cancel := context.WithTimeout(p.ctx, sensorTimeout)
		err := p.handle(ctx, it)
		cancel()
		p.finish(line, it, err)
	}
}

// finish answers the broker for one attempt, or keeps the message at the
// head of its line for another. Retrying here rather than handing it back
// (Nak) is what keeps the order: handed back, it would return behind the
// agent's newer snapshots.
func (p *ingestPool) finish(line *ingestLine, it *ingestItem, err error) {
	p.mu.Lock()
	line.busy, it.running = false, false
	answer := jetstream.Msg.Ack
	switch {
	case err == nil:
	case errors.Is(err, errDiscard):
		answer = jetstream.Msg.Term
	case p.closing:
		p.mu.Unlock()
		return // still held; release hands it back
	default:
		now := time.Now()
		refused, away := refusedForContent(err), databaseAway(err)
		if away || it.tries < maxRedeliveries && !(refused && now.Before(line.noRetryUntil)) {
			if !away {
				it.tries++
			}
			line.insert(it)
			line.parked = true
			time.AfterFunc(p.delay, func() {
				p.mu.Lock()
				defer p.mu.Unlock()
				line.parked = false
				p.schedule(line)
			})
			p.mu.Unlock()
			return
		}
		if refused {
			line.noRetryUntil = now.Add(p.holdoff)
		}
		p.logger.Error("dropping message after repeated failures",
			"kind", p.kind, "subject", it.subject, "deliveries", it.tries, "error", err)
		answer = jetstream.Msg.Term
	}
	msg := it.msg
	delete(p.held, it.seq)
	p.bytes -= len(it.data)
	p.room.Signal()
	p.schedule(line)
	p.mu.Unlock()
	if err := answer(msg); err != nil {
		// Redelivered later, and recognised as already stored then.
		p.logger.Debug("answering the broker failed", "kind", p.kind, "error", err)
	}
}

// touchLoop tells the broker that what is held is still being worked on, so
// waiting in a line or for a retry never looks like a lost message.
func (p *ingestPool) touchLoop(every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-ticker.C:
		}
		now := time.Now()
		var due []jetstream.Msg
		p.mu.Lock()
		for _, it := range p.held {
			if now.Sub(it.touched) >= every/2 {
				it.touched = now
				due = append(due, it.msg)
			}
		}
		for _, l := range p.lines {
			p.schedule(l) // forgets idle lines whose holdoff has passed
		}
		p.mu.Unlock()
		for _, m := range due {
			_ = m.InProgress()
		}
	}
}

// close stops workers from taking anything new and unblocks submit.
func (p *ingestPool) close() {
	p.mu.Lock()
	p.closing = true
	p.work.Broadcast()
	p.room.Broadcast()
	p.mu.Unlock()
}

// drain waits for the attempts under way, cancelling them after grace.
func (p *ingestPool) drain(grace time.Duration) {
	done := make(chan struct{})
	go func() { p.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		p.cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
	p.cancel()
	close(p.stop)
}

// release hands everything not processed back to the broker, oldest first,
// so the next server gets it at once instead of after the ack wait.
func (p *ingestPool) release() {
	p.mu.Lock()
	var back []*ingestItem
	for seq, it := range p.held {
		if !it.running {
			back = append(back, it)
			delete(p.held, seq)
		}
	}
	p.mu.Unlock()
	slices.SortFunc(back, func(a, b *ingestItem) int {
		if a.seq < b.seq {
			return -1
		}
		return 1
	})
	for _, it := range back {
		_ = it.msg.Nak()
	}
}

// sensorIngest is the running sensor consumer.
type sensorIngest struct {
	s       *Server
	consume jetstream.ConsumeContext
	pool    *ingestPool
	once    sync.Once
}

// Stop finishes the writes under way, hands the rest back to the broker and
// returns once that is done. Later calls wait for the first.
func (c *sensorIngest) Stop() {
	c.once.Do(func() {
		c.pool.close()
		// Drain, not Stop: Stop throws away what the client has buffered,
		// which would then be missing until the ack wait runs out.
		closed := c.consume.Closed()
		c.consume.Drain()
		c.pool.drain(sensorDrainGrace)
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
		}
		c.pool.release()
		if err := c.s.nc.FlushTimeout(2 * time.Second); err != nil {
			c.s.logger.Warn("handing sensor snapshots back to the broker failed; it redelivers them after the ack wait", "error", err)
		}
	})
}

// consumeSensors persists periodic sensor snapshots (processes, services,
// installed_apps — see proto.SensorKind) into the agent_sensor_data cache.
// One consumer handles every sensor kind; SensorSnapshot.Sensor says which.
func (s *Server) consumeSensors(ctx context.Context) (*sensorIngest, error) {
	cons, err := s.js.CreateOrUpdateConsumer(ctx, bnats.AgentStreamName, jetstream.ConsumerConfig{
		Durable:       "server-sensors",
		FilterSubject: bnats.AgentSensorWildcard(),
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       sensorAckWait,
		MaxAckPending: sensorMaxHeld,
	})
	if err != nil {
		return nil, fmt.Errorf("create sensors consumer: %w", err)
	}
	workers := sensorWorkers(s.store.MaxConns())
	pool := newIngestPool(ctx, s.logger, "sensor", s.ingestSensorMessage)
	info, err := cons.Info(ctx)
	if err != nil {
		return nil, fmt.Errorf("read sensors consumer: %w", err)
	}
	pool.awaitBacklog(info.NumAckPending, sensorBacklogWait)
	pool.start(workers, sensorTouchEvery)
	// A single fetch is bounded in bytes too. The limit has to exceed the
	// largest message the broker accepts, or that message could never be
	// fetched and the consumer would stall on it.
	fetchBytes := max(16<<20, 2*int(s.nc.MaxPayload()))
	consume, err := cons.Consume(func(msg jetstream.Msg) {
		// The agent, from the subject the broker authorized. A subject that
		// names none is discarded by the worker.
		key, ok := bnats.AgentIDFromSubject(msg.Subject())
		if !ok {
			key = msg.Subject()
		}
		pool.submit(key, msg)
	}, jetstream.PullMaxMessagesWithBytesLimit(sensorMaxHeld/2, fetchBytes))
	if err != nil {
		pool.close()
		pool.drain(0)
		return nil, err
	}
	c := &sensorIngest{s: s, consume: consume, pool: pool}
	// Start draining when the server is told to stop, not once the HTTP
	// server has finished shutting down.
	context.AfterFunc(ctx, c.Stop)
	s.logger.Info("sensor ingest started", "workers", workers)
	return c, nil
}
