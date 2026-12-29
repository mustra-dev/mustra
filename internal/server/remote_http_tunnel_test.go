package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Where WebSockets are blocked, Guacamole's client opens its tunnel over
// plain HTTP requests. The session has to count as open then too, or it is
// ended, and its temporary account removed, three minutes in.
func TestHTTPTunnelKeepsARemoteSessionOpen(t *testing.T) {
	s := openIntegrityTestServer(t)
	ctx := context.Background()
	const uuid = "3f0c7a52-8d1e-4b6f-9a27-5c1d2e3f4a5b"
	reading, finish := make(chan struct{}), make(chan struct{})
	guac := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.RawQuery == "connect":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "GUAC_ID=conn") {
				http.Error(w, "the connect request lost its body", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, uuid)
		case strings.HasPrefix(r.URL.RawQuery, "read:"+uuid):
			w.(http.Flusher).Flush()
			close(reading)
			<-finish
			fmt.Fprint(w, "4.sync,1.1;")
		}
	}))
	defer guac.Close()
	for k, v := range map[string]string{settingRemoteProvider: "guacamole", settingRemoteGuacURL: guac.URL + "/guacamole"} {
		before, err := s.store.GetSetting(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.store.SetSetting(ctx, k, v, "test"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.store.SetSetting(ctx, k, before, "test") })
	}
	id, token, agent := idgen.New("rs"), idgen.New("tok"), idgen.New("agt-")
	if err := s.store.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "win-01", OS: "windows", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.store.DeleteAgent(ctx, agent) })
	if err := s.store.CreateRemoteSession(ctx, store.RemoteSession{ID: id, AgentID: agent, Hostname: "win-01", Username: "alice",
		Protocol: "rdp", Provider: "guacamole"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.store.EndRemoteSession(ctx, id, "test over") })
	if err := s.store.SetRemoteSessionToken(ctx, id, "sealed", remoteTokenHash(token)); err != nil {
		t.Fatal(err)
	}

	console := httptest.NewServer(http.HandlerFunc(s.handleGuacamoleProxy))
	defer console.Close()
	resp, err := http.Post(console.URL+"/guacamole/tunnel?connect", "application/x-www-form-urlencoded; charset=UTF-8",
		strings.NewReader("token="+token+"&GUAC_ID=conn&GUAC_TYPE=c"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(got) != uuid {
		t.Fatalf("connect answered %d %q", resp.StatusCode, got)
	}

	done := make(chan string)
	go func() {
		resp, err := http.Get(console.URL + "/guacamole/tunnel?read:" + uuid + ":0")
		if err != nil {
			done <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		done <- string(b)
	}()
	<-reading
	open := func() bool {
		s.tunnels.mu.Lock()
		defer s.tunnels.mu.Unlock()
		return s.tunnels.open[id] != nil
	}
	if !open() {
		t.Error("a read in progress does not keep the session open")
	}
	seen, err := s.store.GetRemoteSession(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	close(finish)
	if body := <-done; body != "4.sync,1.1;" {
		t.Errorf("read answered %q", body)
	}
	eventually(t, "the read to be released", func() bool {
		after, err := s.store.GetRemoteSession(ctx, id)
		return err == nil && !open() && after.LastSeen.After(seen.LastSeen)
	})
}

// A tunnel ID this server did not hand out keeps nothing open, and ones not
// used for a while are forgotten.
func TestHTTPTunnelsAreForgotten(t *testing.T) {
	var ts remoteTunnels
	answer := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
	}
	ts.learn("rs-1", answer(http.StatusOK, "one"))
	ts.learn("rs-2", answer(http.StatusForbidden, "two"))
	long := answer(http.StatusOK, strings.Repeat("x", 500))
	ts.learn("rs-3", long)
	if b, _ := io.ReadAll(long.Body); len(b) != 500 {
		t.Errorf("the answer reached the client with %d of 500 bytes", len(b))
	}
	if ts.session("one") != "rs-1" || ts.session("two") != "" || ts.session("three") != "" || len(ts.http) != 1 {
		t.Fatalf("known tunnels: %v", ts.http)
	}
	ts.http["one"] = httpTunnel{session: "rs-1", used: time.Now().Add(-httpTunnelForget - time.Second)}
	ts.learn("rs-4", answer(http.StatusOK, "four"))
	if ts.session("one") != "" || ts.session("four") != "rs-4" {
		t.Errorf("after the grace: %v", ts.http)
	}
}
