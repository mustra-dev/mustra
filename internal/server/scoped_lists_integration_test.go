package server

import (
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// Somebody with rights over one computer group sees all of its results, also
// when the rest of the fleet has more and newer ones than a list holds.
func TestListsAreLimitedAfterManagementRights(t *testing.T) {
	f := newRevealFixture(t)
	other := f.online("elsewhere")
	who := f.scopedUser(f.staticGroup(f.agent), auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsCollect)
	nobody := f.scopedUser(f.staticGroup(), auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsCollect)
	f.report(proto.RevealMatch{Path: "/home/x/mine.csv", PatternID: "email", Count: 1, Confirmed: 1, SHA256: "aa"})
	tag := idgen.New("lim-")
	t.Cleanup(func() {
		mdmTestExec(t, `DELETE FROM evidence WHERE id LIKE $1 || '%'`, tag)
		mdmTestExec(t, `DELETE FROM reveal_file_actions WHERE id LIKE $1 || '%'`, tag)
		mdmTestExec(t, `DELETE FROM reveal_matches WHERE agent_id = $1`, other)
	})
	mdmTestExec(t, `INSERT INTO reveal_matches (rule_id, agent_id, path, pattern_id, count, confirmed)
		SELECT $1, $2, '/srv/' || g, 'email', 9, 9 FROM generate_series(1, 2000) g`, f.rule.ID, other)
	mdmTestExec(t, `INSERT INTO evidence (id, agent_id, kind, requested_by, requested_at)
		SELECT $1 || g, CASE WHEN g = 0 THEN $2 ELSE $3 END, 'files', 'test', now() - CASE WHEN g = 0 THEN interval '1 hour' ELSE interval '0' END
		FROM generate_series(0, 500) g`, tag, f.agent, other)
	mdmTestExec(t, `INSERT INTO reveal_file_actions (id, run_id, agent_id, action, path, sha256, state, requested_at)
		SELECT $1 || g, 'run', CASE WHEN g = 0 THEN $2 ELSE $3 END, 'delete', '/x', 'aa', 'done', now() - CASE WHEN g = 0 THEN interval '1 hour' ELSE interval '0' END
		FROM generate_series(0, 1000) g`, tag, f.agent, other)

	for route, key := range map[string]string{"GET /api/reveal/results": "matches", "GET /api/evidence": "evidence", "GET /api/reveal/file-actions": "actions"} {
		agents := func(w []byte) []string {
			t.Helper()
			var body map[string]json.RawMessage
			var rows []struct {
				AgentID string `json:"agent_id"`
			}
			if err := json.Unmarshal(w, &body); err != nil {
				t.Fatalf("%s: %s", route, w)
			}
			if err := json.Unmarshal(body[key], &rows); err != nil || rows == nil {
				t.Fatalf("%s: %s is not a list: %v", route, key, err)
			}
			out := []string{}
			for _, r := range rows {
				out = append(out, r.AgentID)
			}
			return out
		}
		if got := agents(f.do(who, route, "").Body.Bytes()); len(got) != 1 || got[0] != f.agent {
			t.Errorf("%s: %d rows, want the one of the reader's own endpoint", route, len(got))
		}
		if got := agents(f.do(nobody, route, "").Body.Bytes()); len(got) != 0 {
			t.Errorf("%s: %d rows for somebody with rights over no endpoint", route, len(got))
		}
	}
}
