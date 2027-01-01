package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// The page downloaded every result of the fleet to show 500 of them. Asked
// for fewer, the counts are still those of all.
func TestComplianceResultsCanBeLimited(t *testing.T) {
	s, _, ids := rolloutFixture(t)
	pool := testPool(t)
	policy := idgen.New("pol-")
	for i, id := range ids {
		for check, state := range map[string]string{"c1": "fail", "c2": []string{"pass", "fail", "unknown"}[i]} {
			if _, err := pool.Exec(t.Context(), `INSERT INTO compliance_results (agent_id, policy_id, check_id, title, severity, state, detail, checked_at)
				VALUES ($1,$2,$3,$3,'high',$4,'',$5)`, id, policy, check, state, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	get := func(query string) complianceResultsResponse {
		t.Helper()
		w := callSave(s.handleComplianceResults, "GET", "/api/compliance/results"+query, "", "")
		var out complianceResultsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); w.Code != http.StatusOK || err != nil {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		return out
	}
	all, some := get(""), get("?state=fail&limit=2")
	if len(all.Results) != all.Matching || all.Matching < 6 {
		t.Errorf("everything: %d of %d", len(all.Results), all.Matching)
	}
	if len(some.Results) != 2 || some.Matching != all.States["fail"] || some.States["pass"] != all.States["pass"] || some.EndpointsReporting != all.EndpointsReporting {
		t.Errorf("limited: %d of %d, %v; all %v", len(some.Results), some.Matching, some.States, all.States)
	}
	for _, c := range some.Checks {
		if c.PolicyID == policy && len(c.FailingOn) != c.Fail {
			t.Errorf("%s fails on %d, names %v", c.CheckID, c.Fail, c.FailingOn)
		}
	}
	for _, query := range []string{"?limit=0", "?limit=-1", "?limit=x", "?limit=99999999999999999999", "?state=bad"} {
		if w := callSave(s.handleComplianceResults, "GET", "/api/compliance/results"+query, "", ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, w.Code)
		}
	}
}
