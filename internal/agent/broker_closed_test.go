package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

// brokerProxy stands between a client and the broker, to say something to the
// client that the broker would.
type brokerProxy struct {
	addr  string
	mu    sync.Mutex
	conns []net.Conn
}

func newBrokerProxy(t *testing.T, broker string) *brokerProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &brokerProxy{addr: l.Addr().String()}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", strings.TrimPrefix(broker, "nats://"))
			if err != nil {
				c.Close()
				continue
			}
			go func() { _, _ = io.Copy(up, c); up.Close() }()
			go func() {
				// By lines, so that what say adds is not put inside one.
				// Payloads end in a line end too.
				r := bufio.NewReader(up)
				for {
					line, err := r.ReadString('\n')
					p.mu.Lock()
					_, werr := io.WriteString(c, line)
					p.mu.Unlock()
					if err != nil || werr != nil {
						c.Close()
						return
					}
				}
			}()
			p.mu.Lock()
			p.conns = append(p.conns, c)
			p.mu.Unlock()
		}
	}()
	return p
}

func (p *brokerProxy) say(line string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_, _ = io.WriteString(c, line+"\r\n")
	}
}

// The client gives a connection up for good after an error it does not know.
// The agent then starts again; it used to run on, deaf, until its service was
// restarted.
func TestAConnectionClosedForGoodRestartsTheAgent(t *testing.T) {
	defer func(d time.Duration) { brokerClosedWait = d }(brokerClosedWait)
	brokerClosedWait = 10 * time.Millisecond
	broker := natsServerForTest(t)
	harness, err := gonats.Connect(broker)
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	answer := make(chan bool, 1) // whether to answer registrations
	answer <- true
	registered := make(chan struct{}, 100)
	if _, err := harness.Subscribe("beacon.register", func(m *gonats.Msg) {
		yes := <-answer
		answer <- yes
		if yes {
			b, _ := json.Marshal(proto.RegisterResponse{AgentID: "agt-0123456789abcdef0123456789abcdef"})
			_ = m.Respond(b)
		}
		registered <- struct{}{}
	}); err != nil {
		t.Fatal(err)
	}
	_ = harness.Flush()
	for name, answers := range map[string]bool{"registered": true, "while registering": false} {
		t.Run(name, func(t *testing.T) {
			<-answer
			answer <- answers
			for len(registered) > 0 {
				<-registered
			}
			proxy := newBrokerProxy(t, broker)
			a := New(Config{NATSURL: "nats://" + proxy.addr, Site: "default", DataDir: filepath.Join(t.TempDir(), "mustra-agent.db"),
				HeartbeatInterval: time.Hour, FactsInterval: time.Hour, SensorInterval: time.Hour,
				Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: testLogLevel()}))})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- a.Run(ctx) }()
			select {
			case <-registered:
			case err := <-done:
				t.Fatalf("Run returned early: %v", err)
			case <-time.After(60 * time.Second):
				t.Fatal("the agent did not register")
			}
			time.Sleep(200 * time.Millisecond)
			proxy.say("-ERR 'Something New Went Wrong'")
			select {
			case err := <-done:
				if !errors.Is(err, ErrRestart) {
					t.Fatalf("Run returned %v, want ErrRestart", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("the agent runs on without a connection")
			}
		})
	}
}
