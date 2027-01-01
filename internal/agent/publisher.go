package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// publishTimeout bounds a single JetStream publish attempt (including the
// server ack round-trip) so a stalled connection can't hang the caller.
const publishTimeout = 3 * time.Second

// latestPublishTimeout is the longer budget for a latest-wins publish. A
// heartbeat that takes five seconds over a slow link is still a heartbeat;
// timing it out at three and buffering it behind a backlog is what made a
// MacBook on a VPN look offline for an afternoon while its process events
// streamed in fine.
const latestPublishTimeout = 8 * time.Second

// maxOutboxAttempts is how many flush cycles the message at the head of
// the outbox may fail before it is dropped.
//
// The outbox drains in order, which is what preserves it — but it also
// means one permanently undeliverable message blocks everything behind it
// forever, and does so quietly. That is not theoretical: an agent
// publishing to a subject its NATS credential did not allow got no ack,
// timed out every five seconds, and held a completed patch result hostage
// behind it while heartbeats (which publish directly) carried on as though
// nothing were wrong.
//
// Only a message that fails while the broker takes others is undeliverable.
// A broker whose disk is full takes none, and dropping the head then threw
// away one result after another until somebody made room.
const maxOutboxAttempts = 10

// flushBatch is how many outbox messages are in flight at once during a
// flush. Publishing one at a time costs a round-trip per message: at 70 ms
// that is 14 messages a second, and a two-day backlog of process events
// takes longer to drain than it took to collect. JetStream keeps order per
// connection, so a batch is acked in order and deleted up to the first
// failure.
const flushBatch = 64

// asyncAckTimeout is when a message sent in a batch counts as unanswered, as
// long as a full batch is waited for. The library keeps one that never is (the
// broker does not answer a publish it does not allow) until then: without a
// limit every later batch waits for it as well, and at 4,000 of them the
// library takes no more.
const asyncAckTimeout = publishTimeout + flushBatch*ackTimePerMessage

// ackTimePerMessage is what each message adds to the wait for its batch.
const ackTimePerMessage = 50 * time.Millisecond

func agentJetStream(nc *nats.Conn) (jetstream.JetStream, error) {
	return bnats.JetStream(nc, jetstream.WithPublishAsyncTimeout(asyncAckTimeout))
}

// Buffered telemetry has a shelf life. The server keeps the process
// timeline for 48 hours, so a batch queued longer than that would be
// pruned on arrival; dropping it here instead saves the round-trips. The
// count cap keeps the outbox from growing without bound on an endpoint
// that is offline for weeks.
const (
	telemetryMaxAge = 40 * time.Hour
	outboxMaxCount  = 100000
	// offlinePruneEvery is how often these limits are applied while there is
	// no connection. Each time reads the whole outbox.
	offlinePruneEvery = 10 * time.Minute
)

// isReportSubject says whether a subject carries the report of one scan or
// one batch of measurements. They travel as sensor snapshots, but each is the
// only copy of what it says: a newer one does not replace it.
func isReportSubject(subject string) bool {
	for _, kind := range []proto.SensorKind{proto.SensorReveal, proto.SensorYara, proto.SensorSaaS, proto.SensorNetSurvey} {
		if strings.HasSuffix(subject, ".sensor."+string(kind)) {
			return true
		}
	}
	return false
}

// isLatestSubject says whether a subject is latest-wins: the server keeps
// only the newest heartbeat, facts and sensor snapshot per endpoint.
func isLatestSubject(subject string) bool {
	if isReportSubject(subject) {
		return false
	}
	return strings.HasSuffix(subject, ".heartbeat") || strings.HasSuffix(subject, ".facts") || strings.Contains(subject, ".sensor.")
}

// isExpirableSubject says whether a buffered message may be dropped when
// it is old or the outbox is full: telemetry streams and latest-wins
// snapshots. Action results, file events and scan reports are never dropped
// by age.
func isExpirableSubject(subject string) bool {
	return isLatestSubject(subject) || strings.HasSuffix(subject, ".procevents") || strings.HasSuffix(subject, ".recevents")
}

// durablePublisher publishes messages via JetStream (so the server's
// heartbeat/facts stream durably captures them) and transparently falls
// back to the bbolt-backed outbox whenever NATS is unreachable or the
// publish fails. A background flush loop drains the outbox in order once
// the connection recovers, so the agent survives a control-plane outage
// with no data loss and no reordering.
type durablePublisher struct {
	nc     *nats.Conn
	js     jetstream.JetStream
	store  *Store
	logger *slog.Logger

	// Head-of-line failure tracking. Only ever touched from the single
	// flush goroutine, so it needs no lock.
	stuckKey      []byte
	stuckAttempts int
	stuckSince    time.Time
	// acked is when the broker last took a message, in Unix nanoseconds.
	acked atomic.Int64
	// pruned is when the limits were last applied without a connection.
	pruned time.Time

	// newest is when the newest snapshot that went out directly or was
	// buffered was made, by subject. A buffered one from before that is out of
	// date, and the server takes the one that arrives last for the newest.
	newestMu sync.Mutex
	newest   map[string]time.Time
}

func newDurablePublisher(nc *nats.Conn, js jetstream.JetStream, store *Store, logger *slog.Logger) *durablePublisher {
	return &durablePublisher{nc: nc, js: js, store: store, logger: logger}
}

// Publish attempts an immediate durable publish; on any failure (including
// "not connected") it buffers the message locally instead of returning an
// error, since buffering is the expected, non-exceptional path during an
// outage. It only returns an error if even buffering fails (disk full,
// etc.) — that's the one case the caller can't recover from here.
func (p *durablePublisher) Publish(ctx context.Context, subject string, payload []byte) error {
	// The answer can get lost after the message arrived. The buffered copy
	// then carries the same ID, so that it is not counted again.
	id := newMessageID()
	if p.nc.IsConnected() {
		pctx, cancel := context.WithTimeout(ctx, publishTimeout)
		_, err := p.js.PublishMsg(pctx, outgoing(subject, payload), jetstream.WithMsgID(id))
		cancel()
		if err == nil {
			p.noteAck()
			return nil
		}
		p.logger.Warn("publish failed, buffering", "subject", subject, "error", err)
	}
	return p.store.Enqueue(BufferedMessage{ID: id, Subject: subject, Payload: payload, Queued: time.Now()})
}

// outgoing is a message as it is sent now. Each attempt makes its own, so that
// the time in it is that of the attempt.
func outgoing(subject string, payload []byte) *nats.Msg {
	return &nats.Msg{Subject: subject, Data: payload,
		Header: nats.Header{proto.SentAtHeader: {time.Now().UTC().Format(time.RFC3339Nano)}}}
}

func newMessageID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return proto.MessageIDPrefix + hex.EncodeToString(b[:])
}

// PublishLatest is Publish for a latest-wins subject: a longer attempt,
// and on failure the buffered copy replaces any older one for the same
// subject. The flush loop sends these ahead of the telemetry backlog.
func (p *durablePublisher) PublishLatest(ctx context.Context, subject string, payload []byte) error {
	made := time.Now()
	if p.nc.IsConnected() {
		pctx, cancel := context.WithTimeout(ctx, latestPublishTimeout)
		_, err := p.js.PublishMsg(pctx, outgoing(subject, payload))
		cancel()
		if err == nil {
			p.newestMu.Lock()
			p.noteNewest(subject, made)
			p.newestMu.Unlock()
			p.noteAck()
			return nil
		}
		if errors.Is(err, nats.ErrMaxPayload) {
			return err // it would be refused from the buffer as well
		}
		p.logger.Warn("publish failed, buffering latest", "subject", subject, "error", err)
	}
	// Held while it is buffered: the same sensor can be collected twice at
	// once, and the attempt above takes seconds, so a newer snapshot may have
	// gone out or been buffered by now.
	p.newestMu.Lock()
	defer p.newestMu.Unlock()
	if made.Before(p.newest[subject]) {
		return nil
	}
	if err := p.store.EnqueueLatest(BufferedMessage{Subject: subject, Payload: payload, Queued: made}); err != nil {
		return err
	}
	p.noteNewest(subject, made)
	return nil
}

// noteNewest is called with newestMu held.
func (p *durablePublisher) noteNewest(subject string, made time.Time) {
	if p.newest == nil {
		p.newest = map[string]time.Time{}
	}
	if !made.Before(p.newest[subject]) {
		p.newest[subject] = made
	}
}

// superseded says whether a newer snapshot than this buffered one went out.
func (p *durablePublisher) superseded(msg BufferedMessage) bool {
	if !isLatestSubject(msg.Subject) {
		return false
	}
	p.newestMu.Lock()
	defer p.newestMu.Unlock()
	return msg.Queued.Before(p.newest[msg.Subject])
}

// runFlushLoop periodically drains the outbox while connected. It stops
// draining at the first failed publish within a tick (preserving order) and
// simply retries on the next tick.
func (p *durablePublisher) runFlushLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.flushOnce(ctx)
		}
	}
}

func (p *durablePublisher) flushOnce(ctx context.Context) {
	if !p.nc.IsConnected() {
		// The outbox grows now, so this is when its limits matter.
		if time.Since(p.pruned) >= offlinePruneEvery {
			p.pruned = time.Now()
			p.pruneOutbox()
		}
		return
	}
	pending, err := p.store.Pending()
	if err != nil {
		p.logger.Warn("check outbox pending count failed", "error", err)
		return
	}
	if pending == 0 {
		return
	}
	p.pruneOutbox()

	// Latest-wins subjects first, one at a time: there are at most a
	// handful (one per subject) and they are what marks the endpoint
	// online.
	err = p.store.DrainWhere(isLatestSubject, func(msg BufferedMessage) error {
		if p.superseded(msg) {
			return nil
		}
		pctx, cancel := context.WithTimeout(ctx, latestPublishTimeout)
		defer cancel()
		_, err := p.js.PublishMsg(pctx, outgoing(msg.Subject, msg.Payload))
		if err == nil {
			p.noteAck()
		}
		return err
	})
	if err != nil {
		// Not a reason to hold back the backlog: one snapshot the broker
		// refuses would keep every queued result here for good. In the
		// backlog it is tried a few times and then dropped.
		p.logger.Warn("outbox flush of latest snapshots stopped early, will retry", "error", err)
	}

	p.flushBacklog(ctx)
}

func (p *durablePublisher) noteAck() { p.acked.Store(time.Now().UnixNano()) }

// noteAnyAck notes that the broker took a message behind one it did not.
func (p *durablePublisher) noteAnyAck(futures []jetstream.PubAckFuture) {
	for _, f := range futures {
		select {
		case <-f.Ok():
			p.noteAck()
			return
		default:
		}
	}
}

// pruneOutbox drops buffered telemetry that is too old or too much to keep.
func (p *durablePublisher) pruneOutbox() {
	if dropped, err := p.store.PruneOutbox(time.Now(), telemetryMaxAge, outboxMaxCount, isExpirableSubject); err != nil {
		p.logger.Warn("outbox prune failed", "error", err)
	} else if dropped > 0 {
		p.logger.Info("dropped stale buffered telemetry", "count", dropped)
	}
}

// flushBacklog sends the ordered backlog, pipelined, up to the first failure.
func (p *durablePublisher) flushBacklog(ctx context.Context) {
	flushed := 0
	for {
		batch, err := p.store.PeekBatch(flushBatch)
		if err != nil {
			p.logger.Warn("read outbox batch failed", "error", err)
			return
		}
		if len(batch) == 0 {
			break
		}
		// Snapshots are here when flushOnce could not send them first. A newer
		// one may have gone out since.
		var outdated [][]byte
		batch = slices.DeleteFunc(batch, func(e OutboxEntry) bool {
			old := p.superseded(e.Msg)
			if old {
				outdated = append(outdated, e.Key)
			}
			return old
		})
		if err := p.store.DeleteKeys(outdated); err != nil {
			p.logger.Error("delete outdated snapshots failed", "error", err)
			return
		}
		if len(batch) == 0 {
			continue
		}
		acked, failed, ferr := p.publishBatch(ctx, batch)
		if acked > 0 {
			keys := make([][]byte, 0, acked)
			for _, e := range batch[:acked] {
				keys = append(keys, e.Key)
			}
			if err := p.store.DeleteKeys(keys); err != nil {
				p.logger.Error("delete flushed outbox entries failed", "error", err)
				return
			}
			flushed += acked
			p.noteAck()
		}
		if failed == nil {
			continue
		}
		// Counted per message, not per subject: on a slow link every flush
		// can end at another message of the same subject, and none is stuck.
		if key := batch[acked].Key; bytes.Equal(key, p.stuckKey) {
			p.stuckAttempts++
		} else {
			p.stuckKey, p.stuckAttempts, p.stuckSince = key, 1, time.Now()
		}
		if p.stuckAttempts >= maxOutboxAttempts && p.acked.Load() >= p.stuckSince.UnixNano() {
			dropped, derr := p.store.DropFirst()
			if derr != nil {
				p.logger.Error("could not drop the stuck outbox message", "error", derr)
			} else {
				p.logger.Error("dropped an undeliverable message to unblock the outbox",
					"subject", dropped.Subject, "queued", dropped.Queued,
					"attempts", p.stuckAttempts, "last_error", ferr)
			}
			p.stuckKey, p.stuckAttempts = nil, 0
			return
		}
		p.logger.Warn("outbox flush stopped early, will retry",
			"flushed", flushed, "subject", failed.Subject,
			"attempts", p.stuckAttempts, "error", ferr)
		return
	}
	p.stuckKey, p.stuckAttempts = nil, 0
	if flushed > 0 {
		p.logger.Info("outbox flushed", "count", flushed)
	}
}

// publishBatch publishes the entries asynchronously and waits for the
// acks. It returns how many leading entries were acked; the first that
// was not, with its error, when one failed. Each publish carries a message
// id (its own, or from its outbox position when an older agent queued it), so a batch whose acks were lost on
// the way back is deduplicated by the server when it is sent again.
func (p *durablePublisher) publishBatch(ctx context.Context, batch []OutboxEntry) (int, *BufferedMessage, error) {
	futures := make([]jetstream.PubAckFuture, 0, len(batch))
	for i, e := range batch {
		if e.Msg.Subject == "(unreadable)" {
			// Deletable, not publishable: count it as acked so the caller
			// removes it, but stop the batch there so nothing is sent
			// out of order around it.
			return i + 1, nil, nil
		}
		id := e.Msg.ID
		if id == "" {
			id = fmt.Sprintf("%s/%x", e.Msg.Subject, e.Key)
		}
		f, err := p.js.PublishMsgAsync(outgoing(e.Msg.Subject, e.Msg.Payload), jetstream.WithMsgID(id))
		if err != nil {
			if i == 0 {
				return 0, &batch[0].Msg, err
			}
			batch = batch[:i]
			futures = futures[:i]
			break
		}
		futures = append(futures, f)
	}
	timeout := publishTimeout + time.Duration(len(futures))*ackTimePerMessage
	select {
	case <-p.js.PublishAsyncComplete():
	case <-time.After(timeout):
	case <-ctx.Done():
		return 0, &batch[0].Msg, ctx.Err()
	}
	for i, f := range futures {
		select {
		case <-f.Ok():
			continue
		case err := <-f.Err():
			p.noteAnyAck(futures[i+1:])
			return i, &batch[i].Msg, err
		default:
			p.noteAnyAck(futures[i+1:])
			return i, &batch[i].Msg, errors.New("no ack within the flush window")
		}
	}
	return len(futures), nil, nil
}
