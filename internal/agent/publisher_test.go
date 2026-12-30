package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// slowLink acknowledges the first perFlush messages of every batch and none
// of the rest.
type slowLink struct {
	jetstream.JetStream
	perFlush, sent int
}

type fakeAck struct {
	jetstream.PubAckFuture
	ok  chan *jetstream.PubAck
	err chan error
}

func (f fakeAck) Ok() <-chan *jetstream.PubAck { return f.ok }
func (f fakeAck) Err() <-chan error            { return f.err }

func (l *slowLink) PublishAsync(string, []byte, ...jetstream.PublishOpt) (jetstream.PubAckFuture, error) {
	f := fakeAck{ok: make(chan *jetstream.PubAck, 1), err: make(chan error, 1)}
	if l.sent < l.perFlush {
		f.ok <- &jetstream.PubAck{}
	} else {
		f.err <- nats.ErrTimeout
	}
	l.sent++
	return f, nil
}

func (l *slowLink) PublishAsyncComplete() <-chan struct{} {
	l.sent = 0
	done := make(chan struct{})
	close(done)
	return done
}

func backlog(t *testing.T, perFlush, messages int) (*durablePublisher, func() int) {
	t.Helper()
	st := openTestStore(t)
	for i := range messages {
		if err := st.Enqueue(BufferedMessage{ID: fmt.Sprint(i), Subject: "beacon.agent.a.actionresult", Payload: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	p := newDurablePublisher(nil, &slowLink{perFlush: perFlush}, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return p, func() int {
		n, err := st.Pending()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
}

// A slow link that gets one message through per flush is making progress. The
// flushes were counted against the subject, so the tenth dropped a message
// that had been tried once.
func TestSlowBacklogDropsNothing(t *testing.T) {
	p, pending := backlog(t, 1, 40)
	for i := range 2 * maxOutboxAttempts {
		p.flushBacklog(context.Background())
		if got, want := pending(), 40-(i+1); got != want {
			t.Fatalf("after flush %d, %d messages are left, want %d", i+1, got, want)
		}
	}
}

// A message that is never acknowledged, while others are, gives way to the
// ones behind it.
func TestUndeliverableMessageIsDropped(t *testing.T) {
	p, pending := backlog(t, 0, 3)
	for range maxOutboxAttempts - 1 {
		p.flushBacklog(context.Background())
	}
	p.noteAck() // a heartbeat
	if got := pending(); got != 3 {
		t.Fatalf("dropped too early: %d left", got)
	}
	p.flushBacklog(context.Background())
	if got := pending(); got != 2 {
		t.Fatalf("%d left, want 2", got)
	}
}

// A broker that takes nothing, because its disk is full, costs no message.
func TestNothingIsDroppedWhileTheBrokerTakesNothing(t *testing.T) {
	p, pending := backlog(t, 0, 3)
	p.noteAck()
	time.Sleep(time.Millisecond)
	for range 5 * maxOutboxAttempts {
		p.flushBacklog(context.Background())
	}
	if got := pending(); got != 3 {
		t.Fatalf("%d left, want 3", got)
	}
	// It takes messages again, but still not this one.
	p.noteAck()
	p.flushBacklog(context.Background())
	if got := pending(); got != 2 {
		t.Fatalf("%d left, want 2", got)
	}
}
