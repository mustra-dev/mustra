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

// An endpoint that is no longer managed is not nagged about, whichever way
// it was retired.
func TestWarrantyWarningsLeaveOutRetiredEndpoints(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	end := time.Now().AddDate(0, 0, 10).Format("2006-01-02")
	f.exec(`INSERT INTO asset_attributes (id, name, label, kind, created_by) VALUES ('attr-warranty-1440', 'warranty_end', 'Warranty end', 'date', 'test') ON CONFLICT DO NOTHING`)
	for _, id := range f.ids {
		f.exec(`INSERT INTO asset_attribute_values (agent_id, attribute_id, value) SELECT $1, id, $2 FROM asset_attributes WHERE name = 'warranty_end'`, id, end)
	}
	if err := f.st.SetAgentManaged(ctx, f.ids[0], false, "manual"); err != nil {
		t.Fatal(err)
	}
	s.checkWarranties(ctx)
	warned := func(id string) int {
		return f.count(`SELECT count(*) FROM notifications WHERE title LIKE 'Warranty %' AND title LIKE '%ring-' || $1`, id)
	}
	if warned(f.ids[0]) != 0 || warned(f.ids[1]) != 1 {
		t.Errorf("warnings: %d for the retired endpoint, %d for one in service", warned(f.ids[0]), warned(f.ids[1]))
	}
	// Taken back into service, it is warned about after all.
	if err := f.st.SetAgentManaged(ctx, f.ids[0], true, ""); err != nil {
		t.Fatal(err)
	}
	s.checkWarranties(ctx)
	if warned(f.ids[0]) != 1 || warned(f.ids[1]) != 1 {
		t.Errorf("after restoring: %d and %d", warned(f.ids[0]), warned(f.ids[1]))
	}
}
