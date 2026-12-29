package server

import (
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// The overview counts and names only endpoints the reader has management
// rights over.
func TestRevealOverviewKeepsToManagementRights(t *testing.T) {
	f := newRevealFixture(t)
	other := f.online("elsewhere")
	mine := f.scopedUser(f.staticGroup(f.agent), auth.PermFleetRead, auth.PermDeployManage)
	nobody := f.scopedUser(f.staticGroup(), auth.PermFleetRead, auth.PermDeployManage)
	f.report(proto.RevealMatch{Path: "/home/x/mine.csv", PatternID: "email", Count: 1, Confirmed: 1, SHA256: "aa"})
	mdmTestExec(t, `INSERT INTO reveal_matches (rule_id, agent_id, path, pattern_id, count, confirmed)
		SELECT $1, $2, '/srv/' || g, 'email', 9, 9 FROM generate_series(1, 5) g`, f.rule.ID, other)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM reveal_matches WHERE agent_id = $1`, other) })

	for name, c := range map[string]struct {
		body []byte
		want int
	}{
		"one endpoint": {f.do(mine, "GET /api/reveal/overview", "").Body.Bytes(), 1},
		"none":         {f.do(nobody, "GET /api/reveal/overview", "").Body.Bytes(), 0},
	} {
		var out revealOverviewResponse
		if err := json.Unmarshal(c.body, &out); err != nil {
			t.Fatalf("%s: %s", name, c.body)
		}
		s := out.Summary
		if out.Endpoints != c.want || s.EndpointsWithConfirmed != c.want || s.FilesMatched != c.want || s.ConfirmedFiles != c.want ||
			s.ByPattern["email"] != c.want || len(s.ByEndpoint) != c.want {
			t.Errorf("%s: %+v, want %d of each", name, out, c.want)
		}
	}
	// Without a limit on their rights, people see all of it.
	all, err := f.st.RevealSummary(f.ctx, nil)
	if err != nil || all.ConfirmedFiles < 6 || len(all.ByEndpoint) < 2 {
		t.Errorf("whole fleet: %+v %v", all, err)
	}
}
