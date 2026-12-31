package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// ask sends one request to a handler as u and answers what came back.
func ask(h http.HandlerFunc, u *store.User, method, target, body string, path ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for i := 0; i+1 < len(path); i += 2 {
		r.SetPathValue(path[i], path[i+1])
	}
	rec := httptest.NewRecorder()
	h(rec, r.WithContext(auth.WithUser(context.Background(), u)))
	return rec
}

// Every form of since that Postgres reads keeps working, and anything else
// is the caller's mistake, however long it is.
func TestAuditSinceThatIsNoTimeIsRefused(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	for since, want := range map[string]int{
		"":                                      200,
		"2026-01-31":                            200,
		"2026-01-31T10:00:00Z":                  200,
		"2026-01-31 10:00:00+02":                200,
		time.Now().Format(time.RFC3339Nano):     200,
		"soon":                                  400,
		"2026-01-31 No/Where":                   400,
		"2026-01-31\x00":                        400,
		"9999999-01-01":                         400,
		strings.Repeat("x", 200<<10):            400,
		"2026-01-31 " + strings.Repeat("9", 50): 400,
	} {
		rec := ask(s.handleAuditEvents, f.author, "GET", "/api/audit?limit=1&since="+url.QueryEscape(since), "")
		if rec.Code != want || rec.Body.Len() > 64<<10 {
			t.Errorf("since %.40q: %d, want %d (%.200s)", since, rec.Code, want, rec.Body)
		}
	}
}
