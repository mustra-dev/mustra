package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// Changing the remote desktop provider away from Guacamole must not leave
// the desktops opened through it running past the end of their window.
func TestRemoteSessionsEndAfterTheProviderIsChanged(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	var answer atomic.Int32
	loggedOut := make(chan string, 10)
	guac := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			loggedOut <- r.URL.Path
			w.WriteHeader(int(answer.Load()))
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		fmt.Fprint(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello")
		_, _ = io.Copy(io.Discard, c) // until the other side goes
	}))
	defer guac.Close()
	set := func(k, v string) {
		t.Helper()
		if err := st.SetSetting(ctx, k, v, "test"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { set(settingRemoteProvider, ""); set(settingRemoteGuacURL, "") })
	set(settingRemoteGuacURL, guac.URL+"/guacamole")
	console := httptest.NewServer(http.HandlerFunc(s.handleGuacamoleProxy))
	defer console.Close()

	for _, c := range []struct {
		name, provider string
		answer         int
		ended          bool
	}{
		{"another provider, Guacamole still runs", "beyondtrust", http.StatusNoContent, true},
		{"another provider, Guacamole refuses", "beyondtrust", http.StatusInternalServerError, true},
		{"no provider", "", http.StatusNoContent, true},
		{"Guacamole refuses and could be connected to again", "guacamole", http.StatusInternalServerError, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			set(settingRemoteProvider, "guacamole")
			id, token := idgen.New("rs"), idgen.New("tok")
			over := time.Now().Add(-time.Minute)
			if err := st.CreateRemoteSession(ctx, store.RemoteSession{ID: id, AgentID: ids[0], Hostname: "win-01", Username: "alice",
				Protocol: "rdp", Provider: "guacamole", ExpiresAt: &over}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.EndRemoteSession(ctx, id, "test over") })
			sealed, err := s.sealSetting(remoteSessionTokenAAD, token)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.SetRemoteSessionToken(ctx, id, sealed, remoteTokenHash(token)); err != nil {
				t.Fatal(err)
			}
			desktop, err := net.Dial("tcp", strings.TrimPrefix(console.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer desktop.Close()
			fmt.Fprintf(desktop, "GET /guacamole/websocket-tunnel?token=%s HTTP/1.1\r\nHost: console\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", token)
			screen := bufio.NewReader(desktop)
			if resp, err := http.ReadResponse(screen, nil); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("the desktop did not open: %v %v", resp, err)
			}
			if _, err := screen.Discard(len("hello")); err != nil {
				t.Fatal(err)
			}

			set(settingRemoteProvider, c.provider)
			answer.Store(int32(c.answer))
			s.endRemoteSessions(ctx)

			select {
			case p := <-loggedOut:
				if p != "/guacamole/api/tokens/"+token {
					t.Errorf("logged out %s", p)
				}
			default:
				t.Error("Guacamole was not asked to end the session")
			}
			rs, err := st.GetRemoteSession(ctx, id)
			if err != nil || rs == nil {
				t.Fatal(rs, err)
			}
			if got := rs.EndedAt != nil; got != c.ended {
				t.Errorf("ended %v, want %v", got, c.ended)
			}
			wait := 5 * time.Second
			if !c.ended {
				wait = 200 * time.Millisecond
			}
			_ = desktop.SetReadDeadline(time.Now().Add(wait))
			_, err = screen.ReadByte()
			var timeout net.Error
			if open := errorsAsNet(err, &timeout) && timeout.Timeout(); open == c.ended {
				t.Errorf("the desktop is open: %v (%v)", open, err)
			}
		})
	}
}

func errorsAsNet(err error, to *net.Error) bool {
	ne, ok := err.(net.Error)
	*to = ne
	return ok
}
