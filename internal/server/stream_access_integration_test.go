package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// streamFixture serves the protected routes as the console does, behind
// RequireAuth, with the re-check running fast.
type streamFixture struct {
	*mcpFixture
	url string
}

func newStreamFixture(t *testing.T) *streamFixture {
	f := newMCPFixture(t)
	f.s.agentHub, f.s.queryMgr = newHub(), &queryManager{active: map[string]*activeQuery{}}
	f.s.streamRecheck = 25 * time.Millisecond
	srv := httptest.NewServer(f.s.auth.RequireAuth(f.s.routeLog.ServeMux))
	t.Cleanup(srv.Close)
	return &streamFixture{f, srv.URL}
}

// session signs u in and returns the cookie's value.
func (f *streamFixture) session(u *store.User) string {
	f.t.Helper()
	secret := idgen.New("sess-")
	if _, err := f.st.CreateSession(f.ctx, auth.HashSessionToken(secret), u.ID, time.Hour); err != nil {
		f.t.Fatal(err)
	}
	return secret
}

// open starts a request and returns its answer, with a channel that closes
// when the server ends it.
func (f *streamFixture) open(method, path, body string, header http.Header) (*http.Response, <-chan struct{}) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(f.ctx)
	f.t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, method, f.url+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header = header
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { resp.Body.Close() })
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = io.Copy(io.Discard, resp.Body)
	}()
	return resp, ended
}

func cookieOf(session string) http.Header {
	return http.Header{"Cookie": {auth.SessionCookieName(false) + "=" + session}}
}

func (f *streamFixture) goesOn(what string, ended <-chan struct{}) {
	f.t.Helper()
	select {
	case <-ended:
		f.t.Fatalf("%s: the stream ended although nothing changed", what)
	case <-time.After(200 * time.Millisecond):
	}
}

func (f *streamFixture) ends(what string, ended <-chan struct{}) {
	f.t.Helper()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		f.t.Errorf("%s: the stream goes on", what)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A stream is decided on when it opens, and an open tab keeps it for days.
func TestStreamsEndWithTheSignIn(t *testing.T) {
	f := newStreamFixture(t)
	f.s.queryMgr.active["q-facts"] = &activeQuery{ID: "q-facts", Kind: proto.QueryKindFacts, responded: map[string]bool{}, hub: newHub()}
	for _, path := range []string{"/api/agents/stream", "/api/query/q-facts/stream?changes=1"} {
		for what, lose := range map[string]func(u *store.User, session string) error{
			"signed out": func(_ *store.User, session string) error {
				return f.st.DeleteSession(f.ctx, auth.HashSessionToken(session))
			},
			"deactivated": func(u *store.User, _ string) error { _, err := f.st.SetUserActive(f.ctx, u.ID, false); return err },
			"expired": func(_ *store.User, session string) error {
				_, err := testPool(t).Exec(f.ctx, `UPDATE sessions SET expires_at = now() WHERE token = $1`, auth.HashSessionToken(session))
				return err
			},
			"idle past the limit": func(_ *store.User, session string) error {
				_, err := testPool(t).Exec(f.ctx, `UPDATE sessions SET last_seen_at = now() - interval '25 hours' WHERE token = $1`, auth.HashSessionToken(session))
				return err
			},
		} {
			u := f.user(auth.PermFleetRead)
			session := f.session(u)
			resp, ended := f.open("GET", path, "", cookieOf(session))
			if resp.StatusCode != 200 {
				t.Fatalf("%s: %d", path, resp.StatusCode)
			}
			f.goesOn(path, ended)
			must(t, lose(u, session))
			f.ends(path+" "+what, ended)
		}
		u := f.user(auth.PermFleetRead)
		id, secret := f.token(u, false, auth.PermFleetRead)
		_, ended := f.open("GET", path, "", http.Header{"Authorization": {"Bearer " + secret}})
		f.goesOn(path+" by token", ended)
		must(t, f.st.RevokeAPIToken(f.ctx, id))
		f.ends(path+" token revoked", ended)
	}
}

// An open stream is not somebody using the console.
func TestAStreamDoesNotKeepASessionAlive(t *testing.T) {
	f := newStreamFixture(t)
	session := f.session(f.requester)
	_, ended := f.open("GET", "/api/agents/stream", "", cookieOf(session))
	_, err := testPool(t).Exec(f.ctx, `UPDATE sessions SET last_seen_at = now() - interval '1 minute' WHERE token = $1`, auth.HashSessionToken(session))
	must(t, err)
	f.goesOn("a minute idle", ended)
	var idle float64
	must(t, testPool(t).QueryRow(f.ctx, `SELECT extract(epoch FROM now() - last_seen_at) FROM sessions WHERE token = $1`, auth.HashSessionToken(session)).Scan(&idle))
	if idle < 59 {
		t.Errorf("the stream made the session look used %.0f s ago", idle)
	}
}

// A live query's answers are a sensor's, which a content set may keep from
// somebody: when the stream opens and while it is open.
func TestQueryStreamsFollowTheContentSets(t *testing.T) {
	f := newStreamFixture(t)
	f.s.queryMgr.active["q-procs"] = &activeQuery{ID: "q-procs", Kind: proto.QueryKindProcesses, responded: map[string]bool{}, hub: newHub()}
	u := f.user(auth.PermFleetRead)
	h := cookieOf(f.session(u))
	_, ended := f.open("GET", "/api/query/q-procs/stream", "", h)
	f.goesOn("no content set", ended)

	set := store.ContentSet{ID: idgen.New("cs-"), Name: idgen.New("set-"), Contents: map[string][]string{"sensors": {"services"}}}
	must(t, f.st.UpsertContentSet(f.ctx, set))
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM content_sets WHERE id = $1`, set.ID) })
	roles, err := f.st.ListUserRoleIDs(f.ctx, u.ID)
	must(t, err)
	must(t, f.st.SetRoleContentSets(f.ctx, roles[0], []string{set.ID}))
	f.ends("processes no longer granted", ended)
	if resp, _ := f.open("GET", "/api/query/q-procs/stream", "", h); resp.StatusCode != http.StatusForbidden {
		t.Errorf("opened again: %d", resp.StatusCode)
	}
}

// A database that does not answer for a moment is no reason to cut everybody.
func TestAFailedCheckEndsNoStream(t *testing.T) {
	f := newStreamFixture(t)
	r := httptest.NewRequest("GET", "/api/agents/stream", nil)
	r.Header = cookieOf(f.session(f.requester))
	calls := make(chan struct{}, 100)
	ctx, stop := f.s.whileAllowed(r, false, func(context.Context) (bool, error) {
		calls <- struct{}{}
		return false, errors.New("connection refused")
	})
	defer stop()
	<-calls
	<-calls
	if ctx.Err() != nil {
		t.Error("the stream ended")
	}
}

// desktopFixture is a remote session through a stand-in for Guacamole.
func (f *streamFixture) desktop(agent string) (token, uuid string) {
	f.t.Helper()
	uuid = idgen.New("tun-")
	guac := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/websocket-tunnel"):
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			fmt.Fprint(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello")
			_, _ = io.Copy(io.Discard, c)
		case r.URL.RawQuery == "connect":
			fmt.Fprint(w, uuid)
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	f.t.Cleanup(guac.Close)
	for k, v := range map[string]string{settingRemoteProvider: "guacamole", settingRemoteGuacURL: guac.URL + "/guacamole"} {
		must(f.t, f.st.SetSetting(f.ctx, k, v, "test"))
		f.t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), k, "", "test") })
	}
	id := idgen.New("rs")
	token = idgen.New("tok")
	must(f.t, f.st.CreateRemoteSession(f.ctx, store.RemoteSession{ID: id, AgentID: agent, Hostname: f.host, Username: "alice", Protocol: "rdp", Provider: "guacamole"}))
	f.t.Cleanup(func() { _ = f.st.EndRemoteSession(context.Background(), id, "test over") })
	must(f.t, f.st.SetRemoteSessionToken(f.ctx, id, "sealed", remoteTokenHash(token)))
	return token, uuid
}

// dial opens the desktop's WebSocket and returns a channel that closes when it is cut.
func (f *streamFixture) dial(token, session string) <-chan struct{} {
	f.t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(f.url, "http://"))
	must(f.t, err)
	f.t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "GET /guacamole/websocket-tunnel?token=%s HTTP/1.1\r\nHost: console\r\nCookie: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		token, cookieOf(session).Get("Cookie"))
	screen := bufio.NewReader(c)
	if resp, err := http.ReadResponse(screen, nil); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		f.t.Fatalf("the desktop did not open: %v %v", resp, err)
	}
	ended := make(chan struct{})
	go func() { defer close(ended); _, _ = io.Copy(io.Discard, screen) }()
	return ended
}

// A desktop stayed open, and could be worked on, after its user had lost
// every right to it.
func TestRemoteDesktopsEndWithTheAccess(t *testing.T) {
	f := newStreamFixture(t)
	token, uuid := f.desktop(f.agent)
	here, elsewhere := f.staticGroup(f.agent), f.staticGroup()
	roleOf := func(u *store.User) string {
		roles, err := f.st.ListUserRoleIDs(f.ctx, u.ID)
		if err != nil || len(roles) != 1 {
			t.Fatal(roles, err)
		}
		return roles[0]
	}
	change := func(u *store.User, perms []string, group string) error {
		_, err := f.st.UpdateRole(f.ctx, roleOf(u), idgen.New("role-"), "", perms, []string{group})
		f.s.invalidateAccess()
		return err
	}
	both := []string{auth.PermFleetRead, auth.PermDeployManage}
	for what, lose := range map[string]func(u *store.User, session string) error{
		"signed out": func(_ *store.User, session string) error {
			return f.st.DeleteSession(f.ctx, auth.HashSessionToken(session))
		},
		"deactivated":         func(u *store.User, _ string) error { _, err := f.st.SetUserActive(f.ctx, u.ID, false); return err },
		"permission lost":     func(u *store.User, _ string) error { return change(u, both[:1], here) },
		"computer group lost": func(u *store.User, _ string) error { return change(u, both, elsewhere) },
	} {
		u := f.scopedUser(here, both...)
		session := f.session(u)
		ended := f.dial(token, session)
		f.goesOn(what, ended)
		must(t, lose(u, session))
		f.ends("a desktop after "+what, ended)
	}

	// Over plain HTTP every read and write is a request of its own.
	u := f.scopedUser(here, both...)
	h := cookieOf(f.session(u))
	form := h.Clone()
	form.Set("Content-Type", "application/x-www-form-urlencoded")
	ask := func(method, query, body string) int {
		t.Helper()
		resp, ended := f.open(method, "/guacamole/tunnel?"+query, body, form)
		<-ended
		return resp.StatusCode
	}
	for _, want := range []int{200, 403} {
		for _, c := range [][3]string{{"POST", "connect", "token=" + token}, {"GET", "read:" + uuid + ":0", ""}, {"POST", "write:" + uuid, "4.sync,1.1;"}} {
			if code := ask(c[0], c[1], c[2]); code != want {
				t.Errorf("%s: %d, want %d", c[1], code, want)
			}
		}
		f.s.invalidateAccess()
		must(t, change(u, both, elsewhere))
	}
}

// Working on a desktop is using the console: the idle limit does not cut it.
func TestAnOpenDesktopIsUseOfTheSession(t *testing.T) {
	f := newStreamFixture(t)
	token, _ := f.desktop(f.agent)
	session := f.session(f.requester)
	ended := f.dial(token, session)
	_, err := testPool(t).Exec(f.ctx, `UPDATE sessions SET last_seen_at = now() - interval '10 minutes' WHERE token = $1`, auth.HashSessionToken(session))
	must(t, err)
	f.goesOn("ten minutes idle", ended)
	var idle float64
	must(t, testPool(t).QueryRow(f.ctx, `SELECT extract(epoch FROM now() - last_seen_at) FROM sessions WHERE token = $1`, auth.HashSessionToken(session)).Scan(&idle))
	if idle > 60 {
		t.Errorf("the session looks %.0f s idle", idle)
	}
}

// An answer under way reads the fleet for whoever asked, and stops with them.
func TestAssistantAnswersEndWithTheAccess(t *testing.T) {
	asked := make(chan struct{}, 10)
	f := newAIChatFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		asked <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	f.s.streamRecheck = 25 * time.Millisecond
	srv := httptest.NewServer(f.s.auth.RequireAuth(f.s.routeLog.ServeMux))
	t.Cleanup(srv.Close)
	sf := &streamFixture{f.mcpFixture, srv.URL}
	for _, stream := range []string{"true", "false"} {
		u := f.user(auth.PermFleetRead, auth.PermAIUse)
		h := cookieOf(sf.session(u))
		go func() {
			<-asked
			_, _ = f.st.SetUserActive(context.Background(), u.ID, false)
		}()
		began := time.Now()
		resp, _ := sf.open("POST", "/api/ai/chat", `{"stream":`+stream+`,"messages":[{"role":"user","content":"hi"}]}`, h)
		if resp.StatusCode != http.StatusUnauthorized || time.Since(began) > 4*time.Second {
			t.Errorf("stream %s: %d after %s", stream, resp.StatusCode, time.Since(began))
		}
	}
}
