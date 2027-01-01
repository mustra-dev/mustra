package server

import (
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// The records of sessions stopped at 200, 100 and 300 entries without a word,
// so an auditor could take the newest for all there are.
func TestTheListsOfSessionsSayHowManyThereAre(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermSessionsAudit, auth.PermDeployManage, auth.PermFleetRead)
	tag := idgen.New("many-")
	// One left open behind more closed ones than the list holds: its operator
	// resumes it from there.
	mdmTestExec(t, `INSERT INTO shell_sessions (id, agent_id, opened_by, opened_at, closed_at)
SELECT '`+tag+`-' || n, '`+f.ids[0]+`', 'asker', now() - n * interval '1 minute', CASE WHEN n < 230 THEN now() END FROM generate_series(1, 230) n`)
	mdmTestExec(t, `INSERT INTO shell_commands (session_id, agent_id, ran_by, command)
SELECT '`+tag+`-1', '`+f.ids[0]+`', 'asker', 'true' FROM generate_series(1, 320)`)
	mdmTestExec(t, `INSERT INTO remote_sessions (id, agent_id, username, protocol, ended_at)
SELECT '`+tag+`-' || n, '`+f.ids[0]+`', 'asker', 'rdp', now() FROM generate_series(1, 230) n`)
	t.Cleanup(func() {
		mdmTestExec(t, `DELETE FROM shell_sessions WHERE id LIKE '`+tag+`%'`)
		mdmTestExec(t, `DELETE FROM remote_sessions WHERE id LIKE '`+tag+`%'`)
	})
	type answer struct {
		Sessions, Commands []struct {
			ID any `json:"id"`
		}
		Total int
	}
	for _, c := range []struct {
		route, query string
		shown, total int
		exact        bool
	}{
		{"/api/sessions", "", 200, 230, false},
		{"/api/shell/sessions", "", 100, 230, false},
		{"/api/shell/audit", "", 300, 320, false},
		{"/api/shell/audit", "?session_id=" + tag + "-1", 300, 320, true},
		{"/api/shell/audit", "?session_id=" + tag + "-2", 0, 0, true},
	} {
		rec := serveGated(s, "GET "+c.route, "GET", c.route+c.query, "", who, nil)
		var got answer
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err, rec.Body)
		}
		if n := len(got.Sessions) + len(got.Commands); n != c.shown || got.Total < c.total || c.exact && got.Total != c.total {
			t.Errorf("%s%s: %d listed of %d, want %d of %d", c.route, c.query, n, got.Total, c.shown, c.total)
		}
		open := false
		for _, x := range got.Sessions {
			open = open || x.ID == tag+"-230"
		}
		if c.route == "/api/shell/sessions" && !open {
			t.Error("the session still open is not in the list it is resumed from")
		}
	}
	// This one answers a plain list, which has no room for a total.
	rec := serveGated(s, "GET /api/remote/sessions", "GET", "/api/remote/sessions", "", who, nil)
	var list []json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 200 {
		t.Fatal(err, len(list))
	}
	if n := rec.Header().Get("X-Total-Count"); len(n) != 3 || n < "230" {
		t.Errorf("X-Total-Count is %q, want at least 230", n)
	}
}
