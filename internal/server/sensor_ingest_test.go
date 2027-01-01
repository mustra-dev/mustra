package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// brokerLog is what a fake broker heard back, in order.
type brokerLog struct {
	mu      sync.Mutex
	answers []string // "ack 3", "term 4", "nak 5"
	touched map[uint64]int
}

func (b *brokerLog) add(what string, seq uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if what == "touch" {
		if b.touched == nil {
			b.touched = map[uint64]int{}
		}
		b.touched[seq]++
		return nil
	}
	b.answers = append(b.answers, fmt.Sprintf("%s %d", what, seq))
	return nil
}

func (b *brokerLog) list() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.answers)
}

type fakeMsg struct {
	log       *brokerLog
	seq       uint64
	delivered uint64
	data      []byte
	answered  *atomic.Bool // set when this delivery was answered
}

func (m *fakeMsg) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{Sequence: jetstream.SequencePair{Stream: m.seq}, NumDelivered: m.delivered,
		Timestamp: time.Unix(int64(m.seq), 0)}, nil
}
func (m *fakeMsg) Data() []byte         { return m.data }
func (m *fakeMsg) Headers() nats.Header { return nil }
func (m *fakeMsg) Subject() string      { return "test" }
func (m *fakeMsg) Reply() string        { return "" }
func (m *fakeMsg) answer(what string) error {
	if m.answered != nil {
		m.answered.Store(true)
	}
	return m.log.add(what, m.seq)
}
func (m *fakeMsg) Ack() error                       { return m.answer("ack") }
func (m *fakeMsg) DoubleAck(context.Context) error  { return m.answer("ack") }
func (m *fakeMsg) Nak() error                       { return m.answer("nak") }
func (m *fakeMsg) NakWithDelay(time.Duration) error { return m.answer("nak-delay") }
func (m *fakeMsg) InProgress() error                { return m.log.add("touch", m.seq) }
func (m *fakeMsg) Term() error                      { return m.answer("term") }
func (m *fakeMsg) TermWithReason(string) error      { return m.answer("term") }

func testIngestPool(t *testing.T, workers int, handle func(context.Context, *ingestItem) error) (*ingestPool, *brokerLog) {
	t.Helper()
	p := newIngestPool(context.Background(), slog.New(slog.DiscardHandler), "test", handle)
	p.delay = 10 * time.Millisecond
	if workers > 0 {
		p.start(workers, time.Hour)
		t.Cleanup(func() { p.close(); p.drain(5 * time.Second) })
	}
	return p, &brokerLog{}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A snapshot that fails is retried ahead of the same agent's newer ones,
// and other agents do not wait for it.
func TestIngestRetriesKeepAnAgentsOrder(t *testing.T) {
	var mu sync.Mutex
	var handled []uint64
	otherDone := make(chan struct{})
	p, log := testIngestPool(t, 1, func(_ context.Context, it *ingestItem) error {
		if it.key == "b" {
			close(otherDone)
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		handled = append(handled, it.seq)
		if it.seq == 1 && len(handled) < 3 {
			return errors.New("database is restarting")
		}
		return nil
	})
	p.delay = 100 * time.Millisecond
	start := time.Now()
	for _, seq := range []uint64{1, 2, 3} {
		p.submit("a", &fakeMsg{log: log, seq: seq, delivered: 1})
	}
	p.submit("b", &fakeMsg{log: log, seq: 4, delivered: 1})
	<-otherDone
	if waited := time.Since(start); waited > 90*time.Millisecond {
		t.Errorf("another agent waited %s for this one's retry", waited)
	}
	eventually(t, "four answers", func() bool { return len(log.list()) == 4 })
	if want := []uint64{1, 1, 1, 2, 3}; !slices.Equal(handled, want) {
		t.Errorf("handled %v, want %v", handled, want)
	}
	if got, want := log.list(), []string{"ack 4", "ack 1", "ack 2", "ack 3"}; !slices.Equal(got, want) {
		t.Errorf("answers %v, want %v", got, want)
	}
}

// The last server's messages do not come back in stream order, so a new one
// begins once they are all here, or when it has waited long enough.
func TestIngestWaitsForTheBacklog(t *testing.T) {
	for _, c := range []struct {
		name    string
		backlog int
		wait    time.Duration
	}{{"all here", 3, time.Hour}, {"one never comes", 4, 100 * time.Millisecond}} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			var handled []uint64
			p, log := testIngestPool(t, 0, func(_ context.Context, it *ingestItem) error {
				mu.Lock()
				defer mu.Unlock()
				handled = append(handled, it.seq)
				return nil
			})
			p.awaitBacklog(c.backlog, c.wait)
			p.start(2, time.Hour)
			t.Cleanup(func() { p.close(); p.drain(5 * time.Second) })
			p.submit("a", &fakeMsg{log: log, seq: 3, delivered: 2})
			p.submit("a", &fakeMsg{log: log, seq: 4, delivered: 1})
			p.submit("a", &fakeMsg{log: log, seq: 1, delivered: 2})
			time.Sleep(20 * time.Millisecond)
			if got := log.list(); len(got) != 0 {
				t.Errorf("began without the rest: %v", got)
			}
			p.submit("a", &fakeMsg{log: log, seq: 2, delivered: 2})
			eventually(t, "four answers", func() bool { return len(log.list()) == 4 })
			if want := []uint64{1, 2, 3, 4}; !slices.Equal(handled, want) {
				t.Errorf("handled %v, want %v", handled, want)
			}
		})
	}
}

// A full pool cannot wait: nothing makes room until the workers begin.
func TestIngestBacklogLargerThanThePool(t *testing.T) {
	p, log := testIngestPool(t, 0, func(context.Context, *ingestItem) error { return nil })
	p.maxHeld = 2
	p.awaitBacklog(4, time.Hour)
	p.start(1, time.Hour)
	t.Cleanup(func() { p.close(); p.drain(5 * time.Second) })
	for seq := range uint64(4) {
		p.submit("a", &fakeMsg{log: log, seq: seq + 1, delivered: 2})
	}
	eventually(t, "four answers", func() bool { return len(log.list()) == 4 })
}

// A redelivered message goes ahead of newer ones still waiting; one that is
// still held is processed once, and the newer delivery gets the answer.
func TestIngestPlacesRedeliveriesByStreamOrder(t *testing.T) {
	var mu sync.Mutex
	var handled []uint64
	gate := make(chan struct{})
	started := make(chan struct{}, 10)
	p, log := testIngestPool(t, 2, func(_ context.Context, it *ingestItem) error {
		started <- struct{}{}
		<-gate
		mu.Lock()
		defer mu.Unlock()
		handled = append(handled, it.seq)
		return nil
	})
	p.submit("a", &fakeMsg{log: log, seq: 5, delivered: 1})
	<-started
	var oldRunning, oldWaiting, newRunning, newWaiting atomic.Bool
	p.submit("a", &fakeMsg{log: log, seq: 9, delivered: 1, answered: &oldWaiting})
	p.submit("a", &fakeMsg{log: log, seq: 3, delivered: 2})
	p.submit("a", &fakeMsg{log: log, seq: 9, delivered: 2, answered: &newWaiting})
	p.mu.Lock()
	p.held[5].msg.(*fakeMsg).answered = &oldRunning
	p.mu.Unlock()
	p.submit("a", &fakeMsg{log: log, seq: 5, delivered: 2, answered: &newRunning})
	close(gate)
	eventually(t, "three answers", func() bool { return len(log.list()) == 3 })
	if want := []uint64{5, 3, 9}; !slices.Equal(handled, want) {
		t.Errorf("handled %v, want %v", handled, want)
	}
	if oldRunning.Load() || oldWaiting.Load() || !newRunning.Load() || !newWaiting.Load() {
		t.Error("the answer did not go to the newest delivery")
	}
}

// Agents run in parallel up to the worker count; one agent never does.
func TestIngestRunsAgentsInParallelAndOneAgentInOrder(t *testing.T) {
	const workers, agents, perAgent = 4, 40, 50
	var running, peak atomic.Int32
	busy := make([]atomic.Int32, agents)
	last := make([]uint64, agents) // unguarded on purpose: -race proves one worker per agent
	barrier := make(chan struct{})
	var waiting atomic.Int32
	p, log := testIngestPool(t, workers, func(_ context.Context, it *ingestItem) error {
		n := running.Add(1)
		defer running.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		if waiting.Add(1) == workers {
			close(barrier) // reached only if all workers are here at once
		}
		<-barrier
		var agent int
		_, _ = fmt.Sscanf(it.key, "agent-%d", &agent)
		if busy[agent].Add(1) != 1 {
			t.Errorf("agent %d handled by two workers", agent)
		}
		defer busy[agent].Add(-1)
		if it.seq < last[agent] {
			t.Errorf("agent %d: %d after %d", agent, it.seq, last[agent])
		}
		last[agent] = it.seq
		if rand.IntN(20) == 0 {
			return errors.New("transient")
		}
		return nil
	})
	p.delay = time.Millisecond
	for i := range agents * perAgent {
		p.submit(fmt.Sprintf("agent-%d", i%agents), &fakeMsg{log: log, seq: uint64(i + 1), delivered: 1})
	}
	eventually(t, "every answer", func() bool { return len(log.list()) == agents*perAgent })
	if got := peak.Load(); got != workers {
		t.Errorf("%d ran at once, want %d", got, workers)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.held) != 0 || p.bytes != 0 || len(p.lines) != 0 {
		t.Errorf("left behind: %d held, %d bytes, %d lines", len(p.held), p.bytes, len(p.lines))
	}
}

// A message that never succeeds is dropped after the bounded number of
// deliveries, counting those of an earlier server; the next one follows.
func TestIngestDropsPoisonMessages(t *testing.T) {
	var mu sync.Mutex
	tries := map[uint64]int{}
	// One worker: an answer is given after the agent's next message is let go,
	// so two workers may give theirs in either order.
	p, log := testIngestPool(t, 1, func(_ context.Context, it *ingestItem) error {
		mu.Lock()
		defer mu.Unlock()
		tries[it.seq]++
		switch it.seq {
		case 1, 2:
			return errors.New("never works")
		case 3:
			return fmt.Errorf("unreadable: %w", errDiscard)
		}
		return nil
	})
	p.submit("a", &fakeMsg{log: log, seq: 1, delivered: 1})
	p.submit("a", &fakeMsg{log: log, seq: 2, delivered: 4})
	p.submit("a", &fakeMsg{log: log, seq: 3, delivered: 1})
	p.submit("a", &fakeMsg{log: log, seq: 4, delivered: 1})
	eventually(t, "four answers", func() bool { return len(log.list()) == 4 })
	if want := []string{"term 1", "term 2", "term 3", "ack 4"}; !slices.Equal(log.list(), want) {
		t.Errorf("answers %v, want %v", log.list(), want)
	}
	if tries[1] != maxRedeliveries || tries[2] != 2 || tries[3] != 1 {
		t.Errorf("tries %v", tries)
	}
}

// An endpoint with no row has every snapshot refused. They wait out one set
// of retries between them, not one each.
func TestIngestRefusedAgentDoesNotHoldItsWholeQueue(t *testing.T) {
	var calls atomic.Int32
	p, log := testIngestPool(t, 2, func(context.Context, *ingestItem) error {
		calls.Add(1)
		return fmt.Errorf("record: %w", &pgconn.PgError{Code: "23503"})
	})
	const n = 15
	for i := range n {
		p.submit("gone", &fakeMsg{log: log, seq: uint64(i + 1), delivered: 1})
	}
	eventually(t, "every answer", func() bool { return len(log.list()) == n })
	if got, want := int(calls.Load()), maxRedeliveries+n-1; got != want {
		t.Errorf("%d attempts, want %d", got, want)
	}
}

// What is held is bounded in number and in bytes, and a message larger than
// the whole budget still gets through.
func TestIngestHoldsABoundedAmount(t *testing.T) {
	for _, tc := range []struct {
		name              string
		maxHeld, maxBytes int
		size              int
		fits              int
	}{{"count", 3, 1 << 20, 1, 3}, {"bytes", 100, 100, 40, 2}, {"oversize", 100, 100, 500, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			gate := make(chan struct{})
			p, log := testIngestPool(t, 1, func(context.Context, *ingestItem) error { <-gate; return nil })
			p.maxHeld, p.maxBytes = tc.maxHeld, tc.maxBytes
			var taken atomic.Int32
			go func() {
				for i := range 6 {
					p.submit("a", &fakeMsg{log: log, seq: uint64(i + 1), delivered: 1, data: make([]byte, tc.size)})
					taken.Add(1)
				}
			}()
			eventually(t, "the pool to fill", func() bool { return int(taken.Load()) == tc.fits })
			time.Sleep(20 * time.Millisecond)
			if got := int(taken.Load()); got != tc.fits {
				t.Errorf("took %d, want %d", got, tc.fits)
			}
			close(gate)
			eventually(t, "every answer", func() bool { return len(log.list()) == 6 })
		})
	}
}

// Messages waiting in a line are reported as in progress, so the broker does
// not deliver them again.
func TestIngestReportsWaitingMessages(t *testing.T) {
	gate := make(chan struct{})
	p, log := testIngestPool(t, 0, func(context.Context, *ingestItem) error { <-gate; return nil })
	p.start(1, 10*time.Millisecond)
	t.Cleanup(func() { p.close(); p.drain(5 * time.Second) })
	for i := range 3 {
		p.submit("a", &fakeMsg{log: log, seq: uint64(i + 1), delivered: 1})
	}
	eventually(t, "progress reports for all three", func() bool {
		log.mu.Lock()
		defer log.mu.Unlock()
		return log.touched[1] > 1 && log.touched[2] > 1 && log.touched[3] > 1
	})
	close(gate)
	eventually(t, "every answer", func() bool { return len(log.list()) == 3 })
}

// Stopping finishes the write under way and hands the rest back, oldest
// first, including one waiting for a retry and one that arrives meanwhile.
func TestIngestShutdown(t *testing.T) {
	gate, started := make(chan struct{}), make(chan struct{})
	p, log := testIngestPool(t, 0, func(_ context.Context, it *ingestItem) error {
		if it.key == "failing" {
			return errors.New("not now")
		}
		close(started)
		<-gate
		return nil
	})
	p.delay = time.Hour
	p.start(1, time.Hour)
	p.submit("failing", &fakeMsg{log: log, seq: 1, delivered: 1})
	p.submit("a", &fakeMsg{log: log, seq: 2, delivered: 1})
	<-started
	p.submit("a", &fakeMsg{log: log, seq: 4, delivered: 1})
	p.submit("b", &fakeMsg{log: log, seq: 3, delivered: 1})
	p.close()
	p.submit("c", &fakeMsg{log: log, seq: 5, delivered: 1})
	time.AfterFunc(20*time.Millisecond, func() { close(gate) })
	p.drain(5 * time.Second)
	p.release()
	if got, want := log.list(), []string{"ack 2", "nak 1", "nak 3", "nak 4", "nak 5"}; !slices.Equal(got, want) {
		t.Errorf("answers %v, want %v", got, want)
	}
}

// A write that does not finish is cancelled after the grace period and its
// message handed back.
func TestIngestShutdownGivesUpOnAStuckWrite(t *testing.T) {
	started := make(chan struct{})
	p, log := testIngestPool(t, 0, func(ctx context.Context, _ *ingestItem) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	p.start(1, time.Hour)
	p.submit("a", &fakeMsg{log: log, seq: 1, delivered: 1})
	<-started
	p.close()
	p.drain(10 * time.Millisecond)
	p.release()
	if got, want := log.list(), []string{"nak 1"}; !slices.Equal(got, want) {
		t.Errorf("answers %v, want %v", got, want)
	}
}

func TestSensorWorkersLeaveHalfThePool(t *testing.T) {
	for conns, want := range map[int]int{1: 1, 2: 1, 4: 2, 16: 8, 30: 15, 200: maxSensorWorkers} {
		if got := sensorWorkers(conns); got != want {
			t.Errorf("pool of %d: %d workers, want %d", conns, got, want)
		}
	}
}

// Parallel diffs load the watch sets once between them, and a set that was
// invalidated while it was being loaded is not cached.
func TestWatchSetsLoadOnceAndNotStale(t *testing.T) {
	s := &Server{}
	var loads atomic.Int32
	load := func(context.Context) (map[string]*effectiveWatch, error) {
		if loads.Add(1) == 1 {
			time.Sleep(20 * time.Millisecond)
			s.invalidateWatchRoots() // a watchlist saved mid-load
			return map[string]*effectiveWatch{"stale": {}}, nil
		}
		return map[string]*effectiveWatch{"current": {}}, nil
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			sets, err := s.cachedWatchSets(context.Background(), load)
			if err != nil || sets["current"] == nil {
				t.Errorf("sets %v, err %v", sets, err)
			}
		})
	}
	wg.Wait()
	if got := loads.Load(); got != 2 {
		t.Errorf("%d loads, want 2", got)
	}
}
