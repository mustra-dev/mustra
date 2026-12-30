package agent

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// A broker older than the agent does not let it publish a new kind of
// telemetry, and never answers. The client library kept every such message as
// awaiting its answer: each later batch waited its full time, and at 4,000
// of them the library took no more messages at all, so results of patch runs
// were dropped from the outbox as undeliverable.
func TestRefusedMessagesDoNotStopTheOutbox(t *testing.T) {
	bin := os.Getenv("MUSTRA_TEST_NATS_SERVER")
	if bin == "" {
		p, err := exec.LookPath("nats-server")
		if err != nil {
			t.Skip("no nats-server (set MUSTRA_TEST_NATS_SERVER)")
		}
		bin = p
	}
	dir := t.TempDir()
	port := freeTCPPort(t)
	conf := filepath.Join(dir, "nats.conf")
	if err := os.WriteFile(conf, []byte(fmt.Sprintf(`listen: "127.0.0.1:%d"
jetstream { store_dir: %q }
authorization { users = [ { user: a, password: a, permissions: { publish: { deny: ["t.refused"] } } } ] }
`, port, filepath.ToSlash(filepath.Join(dir, "js")))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", conf)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var nc *gonats.Conn
	for i := 0; ; i++ {
		var err error
		nc, err = gonats.Connect(fmt.Sprintf("nats://a:a@127.0.0.1:%d", port), gonats.ErrorHandler(func(*gonats.Conn, *gonats.Subscription, error) {}))
		if err == nil {
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(nc.Close)
	js, err := agentJetStream(nc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "T", Subjects: []string{"t.>"}}); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	p := newDurablePublisher(nc, js, store, slog.New(slog.DiscardHandler))

	refused := OutboxEntry{Msg: BufferedMessage{ID: "r", Subject: "t.refused", Payload: []byte("x")}}
	if acked, failed, _ := p.publishBatch(t.Context(), []OutboxEntry{refused}); acked != 0 || failed == nil {
		t.Fatalf("a refused message: acked %d, failed %v", acked, failed)
	}
	for range 3999 {
		if _, err := js.PublishAsync("t.refused", []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(asyncAckTimeout + time.Second)
	if err := store.Enqueue(BufferedMessage{ID: "ok", Subject: "t.result", Payload: []byte("done"), Queued: time.Now()}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	p.flushBacklog(t.Context())
	if n, _ := store.Pending(); n != 0 {
		t.Errorf("the result is still in the outbox")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("flushing one message took %s", d)
	}
}
