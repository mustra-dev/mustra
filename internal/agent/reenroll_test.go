package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	gonats "github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

const (
	reenrollOldID = "agt-0123456789abcdef0123456789abcdef"
	reenrollNewID = "agt-fedcba9876543210fedcba9876543210"
	reenrollToken = "mte_test"
)

// fakeControlPlane decides connections as the server's auth callout does,
// with the broker's own rules, and answers enrolment and registration.
type fakeControlPlane struct {
	mu         sync.Mutex
	refuseAll  bool            // the server is away: the broker refuses everyone
	refused    map[string]bool // identities whose credential was revoked
	tokenUsed  int
	registered chan string
	refusals   int
}

func (f *fakeControlPlane) set(change func()) { f.mu.Lock(); change(); f.mu.Unlock() }

func (f *fakeControlPlane) allow(user, pass string) (bnats.Permissions, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuseAll {
		f.refusals++
		return bnats.Permissions{}, false
	}
	if bnats.ValidAgentID(user) {
		if f.refused[user] {
			f.refusals++
			return bnats.Permissions{}, false
		}
		p, err := bnats.AgentPermissions(user)
		return p, err == nil
	}
	nonce, legacy, ok := bnats.ParseEnrollUser(user)
	if !ok || legacy || pass != reenrollToken {
		return bnats.Permissions{}, false
	}
	p, err := bnats.EnrollPermissions(nonce, false)
	return p, err == nil
}

func startFakeControlPlane(t *testing.T) (*fakeControlPlane, string) {
	t.Helper()
	bin := os.Getenv("MUSTRA_TEST_NATS_SERVER")
	if bin == "" {
		p, err := exec.LookPath("nats-server")
		if err != nil {
			t.Skip("no nats-server (set MUSTRA_TEST_NATS_SERVER to run the re-enrolment test)")
		}
		bin = p
	}
	key, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := key.PublicKey()
	dir, port := t.TempDir(), freeTCPPort(t)
	conf := filepath.Join(dir, "nats.conf")
	if err := os.WriteFile(conf, []byte(fmt.Sprintf(`listen: "127.0.0.1:%d"
jetstream { store_dir: %q }
authorization {
  users: [ { user: srv, password: s } ]
  auth_callout { issuer: %s, auth_users: [ srv ] }
}
`, port, filepath.Join(dir, "js"), pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", conf)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	url := fmt.Sprintf("nats://127.0.0.1:%d", port)
	var nc *gonats.Conn
	for range 100 {
		if nc, err = gonats.Connect(url, gonats.UserInfo("srv", "s")); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)

	f := &fakeControlPlane{refused: map[string]bool{}, registered: make(chan string, 8)}
	sub := func(subject string, h gonats.MsgHandler) {
		if _, err := nc.Subscribe(subject, h); err != nil {
			t.Fatal(err)
		}
	}
	sub(bnats.AuthCalloutSubject, func(m *gonats.Msg) {
		req, err := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
		if err != nil {
			return
		}
		resp := jwt.NewAuthorizationResponseClaims(req.UserNkey)
		resp.Audience = req.Server.ID
		if p, ok := f.allow(req.ConnectOptions.Username, req.ConnectOptions.Password); ok {
			uc := jwt.NewUserClaims(req.UserNkey)
			uc.Audience = "$G"
			uc.Pub.Allow.Add(p.PubAllow...)
			uc.Sub.Allow.Add(p.SubAllow...)
			uc.Resp = &jwt.ResponsePermission{MaxMsgs: 1, Expires: time.Hour}
			resp.Jwt, _ = uc.Encode(key)
		} else {
			resp.Error = "not authorized"
		}
		token, _ := resp.Encode(key)
		_ = m.Respond([]byte(token))
	})
	sub(bnats.EnrollToken(), func(m *gonats.Msg) {
		f.set(func() { f.tokenUsed++ })
		b, _ := json.Marshal(proto.EnrollResponse{OK: true, AgentID: reenrollNewID, Secret: "new"})
		_ = m.Respond(b)
	})
	sub(bnats.RegisterAgentWildcard(), func(m *gonats.Msg) {
		id := strings.TrimPrefix(m.Subject, bnats.Register()+".")
		b, _ := json.Marshal(proto.RegisterResponse{AgentID: id})
		_ = m.Respond(b)
		f.registered <- id
	})
	_ = nc.Flush()
	return f, url
}

// runReenroll runs the agent as cmd/agent does, restarting it in-process when
// it asks, on a data directory as an earlier install left it: that identity,
// its credential, one undelivered result and the token of a new install.
func runReenroll(t *testing.T, f *fakeControlPlane, url, credential string) string {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "mustra-agent.db")
	st, err := OpenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAgentID(reenrollOldID); err != nil {
		t.Fatal(err)
	}
	if err := st.Enqueue(BufferedMessage{Subject: bnats.AgentActionResult(reenrollOldID), Payload: []byte("{}"), Queued: time.Now()}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	for name, body := range map[string]string{credentialFile: credential, enrollTokenFile: reenrollToken + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{NATSURL: url, Site: "default", DataDir: db, HeartbeatInterval: time.Hour, FactsInterval: time.Hour,
		SensorInterval: time.Hour, Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: testLogLevel()}))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		for {
			err := New(cfg).Run(ctx)
			if errors.Is(err, ErrRestart) {
				continue
			}
			done <- err
			return
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Error("the agent did not stop")
		}
	})
	select {
	case id := <-f.registered:
		if _, err := os.Stat(filepath.Join(dir, enrollTokenFile)); !os.IsNotExist(err) {
			t.Errorf("the enrollment token is still on disk once connected: %v", err)
		}
		return id
	case err := <-done:
		done <- err
		t.Fatalf("the agent exited instead of coming back: %v", err)
	case <-time.After(40 * time.Second):
		t.Fatal("the agent never registered")
	}
	return ""
}

func oldCredential() string {
	b, _ := json.Marshal(agentCredential{AgentID: reenrollOldID, Secret: "old", Via: "token"})
	return string(b)
}

// Revoke credential says to reinstall with a new token. The agent kept to the
// revoked credential and threw the token away, so it never came back.
func TestReinstallWithATokenReplacesARevokedCredential(t *testing.T) {
	f, url := startFakeControlPlane(t)
	f.refused[reenrollOldID] = true
	if id := runReenroll(t, f, url, oldCredential()); id != reenrollNewID {
		t.Fatalf("registered as %s, want the new identity", id)
	}
}

// A reinstall of an endpoint whose credential works keeps it, and its token.
func TestReinstallKeepsAWorkingCredential(t *testing.T) {
	f, url := startFakeControlPlane(t)
	if id := runReenroll(t, f, url, oldCredential()); id != reenrollOldID {
		t.Fatalf("registered as %s, want the identity it had", id)
	}
	if f.tokenUsed != 0 {
		t.Fatal("the token was spent on an endpoint that did not need it")
	}
}

// The broker refuses everyone while the server restarts. That is not a
// revocation, and must not cost the endpoint its identity.
func TestServerAwayDoesNotReplaceTheCredential(t *testing.T) {
	f, url := startFakeControlPlane(t)
	f.refuseAll = true
	go func() {
		for {
			back := false
			f.set(func() {
				if f.refusals >= 2 {
					f.refuseAll, back = false, true
				}
			})
			if back {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	if id := runReenroll(t, f, url, oldCredential()); id != reenrollOldID {
		t.Fatalf("registered as %s, want the identity it had", id)
	}
	if f.tokenUsed != 0 {
		t.Fatal("the token was spent while the server was only away")
	}
}

// A credential file that cannot be read is repaired by the same reinstall.
func TestReinstallWithATokenRepairsADamagedCredential(t *testing.T) {
	f, url := startFakeControlPlane(t)
	if id := runReenroll(t, f, url, `{"agent_id":`); id != reenrollNewID {
		t.Fatalf("registered as %s, want the new identity", id)
	}
}

func TestNewIdentityDropsWhatWasQueuedForTheOldOne(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pending := func() int {
		n, err := st.Pending()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := st.SaveAgentID(reenrollOldID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{reenrollOldID, reenrollNewID, reenrollOldID} {
		if err := st.Enqueue(BufferedMessage{Subject: bnats.AgentActionResult(id), Payload: []byte("{}"), Queued: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveAgentID(reenrollOldID); err != nil || pending() != 3 {
		t.Fatalf("saving the same identity again changed the outbox: %d left, %v", pending(), err)
	}
	if err := st.SaveAgentID(reenrollNewID); err != nil || pending() != 1 {
		t.Fatalf("%d messages left after the identity changed, want the new identity's one (%v)", pending(), err)
	}
}
