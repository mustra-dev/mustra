package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// sentLink records what reaches the broker, which refuses the subjects in
// refuse.
type sentLink struct {
	jetstream.JetStream
	refuse string
	sent   []string
}

func (l *sentLink) take(subject string, payload []byte) error {
	if subject == l.refuse {
		return errors.New("refused")
	}
	l.sent = append(l.sent, string(payload))
	return nil
}

func (l *sentLink) Publish(_ context.Context, subject string, payload []byte, _ ...jetstream.PublishOpt) (*jetstream.PubAck, error) {
	return &jetstream.PubAck{}, l.take(subject, payload)
}

func (l *sentLink) PublishAsync(subject string, payload []byte, _ ...jetstream.PublishOpt) (jetstream.PubAckFuture, error) {
	f := fakeAck{ok: make(chan *jetstream.PubAck, 1), err: make(chan error, 1)}
	if err := l.take(subject, payload); err != nil {
		f.err <- err
	} else {
		f.ok <- &jetstream.PubAck{}
	}
	return f, nil
}

func (l *sentLink) PublishAsyncComplete() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

// connectedConn is a connection to something that only greets like a broker.
func connectedConn(t *testing.T) *nats.Conn {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "INFO {\"server_id\":\"t\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576}\r\n")
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			for range strings.Count(string(buf[:n]), "PING\r\n") {
				_, _ = io.WriteString(c, "PONG\r\n")
			}
		}
	}()
	nc, err := nats.Connect("nats://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func queued(t *testing.T, st *Store, subject, payload string, age time.Duration) {
	t.Helper()
	if err := st.Enqueue(BufferedMessage{Subject: subject, Payload: []byte(payload), Queued: time.Now().Add(-age)}); err != nil {
		t.Fatal(err)
	}
}

// The server takes the snapshot that arrives last for the newest one. A
// snapshot buffered while the endpoint was offline must not arrive after one
// made since.
func TestBufferedSnapshotDoesNotReplaceANewerOne(t *testing.T) {
	st, link := openTestStore(t), &sentLink{}
	p := newDurablePublisher(connectedConn(t), link, st, slog.New(slog.DiscardHandler))
	patches, services := bnats.AgentSensor("a", "patches"), bnats.AgentSensor("a", "services")
	queued(t, st, patches, "old patches", time.Hour)
	queued(t, st, services, "last known services", time.Hour)
	if err := p.PublishLatest(context.Background(), patches, []byte("new patches")); err != nil {
		t.Fatal(err)
	}
	p.flushOnce(context.Background())
	if want := []string{"new patches", "last known services"}; !slices.Equal(link.sent, want) {
		t.Errorf("sent %q, want %q", link.sent, want)
	}
	if n, _ := st.Pending(); n != 0 {
		t.Errorf("%d messages are left", n)
	}
}

// A snapshot the broker refuses does not keep results from being sent.
func TestRefusedSnapshotDoesNotHoldBackResults(t *testing.T) {
	st := openTestStore(t)
	link := &sentLink{refuse: bnats.AgentSensor("a", "patches")}
	p := newDurablePublisher(connectedConn(t), link, st, slog.New(slog.DiscardHandler))
	queued(t, st, link.refuse, "refused", time.Minute)
	queued(t, st, bnats.AgentActionResult("a"), "result", time.Minute)
	for range maxOutboxAttempts + 1 {
		p.flushOnce(context.Background())
	}
	// The result is sent again with the same message ID until the entry in
	// front of it is given up, and the broker drops the copies.
	if !slices.Equal(slices.Compact(link.sent), []string{"result"}) {
		t.Errorf("sent %q, want the result", link.sent)
	}
	if n, _ := st.Pending(); n != 0 {
		t.Errorf("%d messages are left", n)
	}
}

// Reports of scans and measurements outlast a long weekend offline, each of
// them; a snapshot that old is dropped.
func TestScanReportsAreKeptWhileOffline(t *testing.T) {
	st, link := openTestStore(t), &sentLink{}
	p := newDurablePublisher(connectedConn(t), link, st, slog.New(slog.DiscardHandler))
	var want []string
	for _, kind := range []proto.SensorKind{proto.SensorReveal, proto.SensorYara, proto.SensorSaaS, proto.SensorNetSurvey} {
		for _, n := range []string{" 1", " 2"} {
			queued(t, st, bnats.AgentSensor("a", string(kind)), string(kind)+n, 4*24*time.Hour)
			want = append(want, string(kind)+n)
		}
	}
	queued(t, st, bnats.AgentSensor("a", "patches"), "patches", 4*24*time.Hour)
	p.flushOnce(context.Background())
	if !slices.Equal(link.sent, want) {
		t.Errorf("sent %q, want %q", link.sent, want)
	}
}
