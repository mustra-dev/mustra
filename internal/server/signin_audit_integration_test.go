package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestSignInsAreInTheAuditLog(t *testing.T) {
	s, st := identityFixture(t)
	ctx := context.Background()
	a := auth.New(ctx, st, nil, false, slog.New(slog.DiscardHandler))
	s.auth = a
	s.wireMFA()
	hash, err := auth.HashPassword("right-password")
	if err != nil {
		t.Fatal(err)
	}
	name := idgen.New("audited-")
	u, err := st.CreateLocalUser(ctx, idgen.New("usr-"), name, hash, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), u.ID) })
	since := time.Now().UTC().Format(time.RFC3339Nano)
	events := func(action string) []store.AuditEvent {
		t.Helper()
		evs, err := st.ListAuditEvents(ctx, action, "", since, 1000)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.AuditEvent
		for _, e := range evs {
			if e.Action == action {
				out = append(out, e)
			}
		}
		return out
	}
	post := func(path, addr string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = addr + ":4000"
		for _, c := range cookies {
			r.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		if path == "/login/code" {
			a.HandleMFALogin(rec, r)
			return rec
		}
		a.HandleLocalLogin(rec, r)
		return rec
	}
	login := func(addr, user, password string) *httptest.ResponseRecorder {
		t.Helper()
		return post("/login/local", addr, url.Values{"username": {user}, "password": {password}}, nil)
	}

	login("192.0.2.1", name, "right-password")
	got := events("auth.sign_in")
	if len(got) != 1 || got[0].Actor != name || !strings.Contains(got[0].Detail, "192.0.2.1") || !strings.Contains(got[0].Detail, `"password"`) {
		t.Fatalf("a sign-in: %+v", got)
	}

	login("192.0.2.2", name, "wrong-password")
	login("192.0.2.2", "hunter2-typed-in-the-name-field", "x")
	got = events("auth.sign_in_failed")
	if len(got) != 2 || got[1].Target != name || got[1].Outcome != "denied" || got[1].Actor != "" || got[0].Target != "unknown account" {
		t.Fatalf("failed sign-ins: %+v", got)
	}
	all, _ := json.Marshal(got)
	for _, secret := range []string{"hunter2", "wrong-password"} {
		if strings.Contains(string(all), secret) {
			t.Errorf("the audit log holds %q: %s", secret, all)
		}
	}

	// The second step: nothing yet for the password, then a wrong code, then
	// a recovery code.
	if _, err := a.BeginTOTPSetup(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	codes, hashes := auth.NewRecoveryCodes(1)
	if err := st.EnableTOTP(ctx, u.ID, 0, hashes); err != nil {
		t.Fatal(err)
	}
	step := login("192.0.2.3", name, "right-password").Result().Cookies()
	post("/login/code", "192.0.2.3", url.Values{"code": {"aaaa-bbbb"}}, step)
	post("/login/code", "192.0.2.3", url.Values{"code": {codes[0]}}, step)
	if got = events("auth.sign_in"); len(got) != 2 || !strings.Contains(got[0].Detail, "recovery code") {
		t.Errorf("a sign-in with a recovery code: %+v", got)
	}
	if got = events("auth.sign_in_failed"); len(got) != 3 || got[0].Target != name || strings.Contains(got[0].Detail, "aaaa") {
		t.Errorf("a wrong code: %+v", got)
	}

	// A flood, from many addresses and at real and made-up accounts.
	for i := range 500 {
		e := auth.SignIn{Method: "password", IP: fmt.Sprintf("198.51.100.%d", i%250), Reason: "wrong"}
		if i%2 == 0 {
			e.Username = name
		}
		s.auditSignIn(ctx, e)
	}
	if n := len(events("auth.sign_in_failed")); n != signInFailureRows {
		t.Errorf("%d rows for a flood, want %d", n, signInFailureRows)
	}
	s.closeSignInFailures()
	s.closeSignInFailures()
	got = events("auth.sign_in_failed")
	if len(got) != signInFailureRows+1 || !strings.Contains(got[0].Detail, `"attempts":483`) || !strings.Contains(got[0].Detail, name) || len(got[0].Detail) > 1000 {
		t.Errorf("%d rows after the window, the last %+v", len(got), got[0])
	}
	s.auditSignIn(ctx, auth.SignIn{Username: name, Method: "password", IP: "192.0.2.9", Reason: "wrong"})
	if n := len(events("auth.sign_in_failed")); n != signInFailureRows+2 {
		t.Errorf("a new window did not begin: %d rows", n)
	}

	// Hanging up does not keep an attempt out of the log.
	r := httptest.NewRequest("POST", "/login/local", strings.NewReader(url.Values{"username": {"x"}, "password": {"y"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	before := len(events("auth.sign_in_failed"))
	gone, cancel := context.WithCancel(ctx)
	time.AfterFunc(150*time.Millisecond, cancel)
	a.HandleLocalLogin(httptest.NewRecorder(), r.WithContext(gone))
	if n := len(events("auth.sign_in_failed")); n != before+1 {
		t.Errorf("an attempt that hung up left %d rows", n-before)
	}
}
