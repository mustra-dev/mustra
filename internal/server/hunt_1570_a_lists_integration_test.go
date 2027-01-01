package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// The list stopped at 200 and said nothing of the rest. Requests that wait
// can only be decided from it.
func TestTheListsOfRequestsSayHowManyThereAre(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermApprovalsDecide, auth.PermJumpApprove, auth.PermFleetRead)
	tag := idgen.New("many-")
	mdmTestExec(t, `INSERT INTO approval_requests (id, module, summary, method, path, body, requested_by, state, expires_at)
SELECT '`+tag+`-' || st || n, 'deploy', 'many', 'POST', '/x', '{}', 'asker', st, now() + interval '1 hour' FROM generate_series(1, 230) n, unnest(ARRAY['pending','denied']) st`)
	mdmTestExec(t, `INSERT INTO jump_grants (id, agent_id, requested_by, state)
SELECT '`+tag+`-' || st || n, '`+f.ids[0]+`', 'asker', st FROM generate_series(1, 230) n, unnest(ARRAY['pending','denied']) st`)
	t.Cleanup(func() {
		mdmTestExec(t, `DELETE FROM approval_requests WHERE id LIKE '`+tag+`%'`)
		mdmTestExec(t, `DELETE FROM jump_grants WHERE id LIKE '`+tag+`%'`)
	})
	for _, c := range []struct{ route, state, list string }{
		{"/api/approvals", "pending", "requests"}, {"/api/approvals", "denied", "requests"}, {"/api/approvals", "", "requests"},
		{"/api/jump/grants", "pending", "grants"}, {"/api/jump/grants", "denied", "grants"}, {"/api/jump/grants", "", "grants"},
	} {
		rec := serveGated(s, "GET "+c.route, "GET", c.route+"?state="+c.state, "", who, nil)
		var got map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err, rec.Body)
		}
		var rows []struct {
			ID string `json:"id"`
		}
		var total int
		_, _ = json.Unmarshal(got[c.list], &rows), json.Unmarshal(got["total"], &total)
		if c.state == "pending" {
			if len(rows) < 230 || total != len(rows) {
				t.Errorf("%s waiting: %d listed of %d, want all", c.route, len(rows), total)
			}
			continue
		}
		if want := map[string]int{"denied": 230, "": 460}[c.state]; len(rows) != 200 || total < want {
			t.Errorf("%s %q: %d listed of %d, want 200 of at least %d", c.route, c.state, len(rows), total, want)
		}
	}
	// What the same account already asked for is found behind any number.
	same, err := f.st.FindPendingApproval(context.Background(), "asker", "", "/x", []byte("{}"))
	if err != nil || same == nil {
		t.Errorf("the same request was not found: %v %v", same, err)
	}
	for _, c := range [][3]string{{"somebody", "", "/x"}, {"asker", "tok-1", "/x"}, {"asker", "", "/y"}} {
		if other, err := f.st.FindPendingApproval(context.Background(), c[0], c[1], c[2], []byte("{}")); err != nil || other != nil {
			t.Errorf("%v: found %v %v", c, other, err)
		}
	}
}
