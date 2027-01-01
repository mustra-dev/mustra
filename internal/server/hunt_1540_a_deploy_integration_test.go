package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// "Every eligible endpoint" is every one of the fleet: a deployment does not
// wait for a machine that was taken out of it.
func TestDeploymentsLeaveOutRetiredEndpoints(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	f.retire(f.ids[0])
	group := staticGroup(t, f.st, "all", f.ids...)
	pkgID, _ := f.publishedPackage()

	count := func(rec *httptest.ResponseRecorder) (map[string]bool, string) {
		t.Helper()
		if rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		var out struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for id := range f.jobs(out.RunID) {
			got[id] = true
		}
		return got, rec.Body.String()
	}
	for name, target := range map[string]string{"fleet": ``, "group": `,"group_ids":["` + group + `"]`} {
		got, body := count(serveGated(s, "POST /api/deploy/run", "POST", "/api/deploy/run", `{"package_id":"`+pkgID+`","operation":"install"`+target+`}`, f.author, nil))
		if got[f.ids[0]] || !got[f.ids[1]] {
			t.Errorf("%s: jobs for %v: %s", name, got, body)
		}
	}
	// Named, it is what somebody asked for: the job waits for its return.
	got, _ := count(serveGated(s, "POST /api/deploy/run", "POST", "/api/deploy/run", `{"package_id":"`+pkgID+`","operation":"install","agent_ids":["`+f.ids[0]+`"]}`, f.author, nil))
	if !got[f.ids[0]] {
		t.Error("an endpoint named by hand got no job")
	}

	pkg, err := f.st.GetSoftwarePackage(t.Context(), f.commandPackage())
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := s.applicability(t.Context(), *pkg)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.AgentID == f.ids[0] && (r.State != stateNotApplicable || !strings.Contains(r.Reason, "retired")) || r.AgentID == f.ids[1] && r.State != stateInstallEligible {
			t.Errorf("%s: %s %s", r.AgentID, r.State, r.Reason)
		}
	}
	all, err := s.applicabilityAll(t.Context(), []store.SoftwarePackage{*pkg})
	if err != nil {
		t.Fatal(err)
	}
	_, counts, _ := s.applicability(t.Context(), *pkg)
	if all[pkg.ID][stateInstallEligible] != counts[stateInstallEligible] {
		t.Errorf("the catalog counts %v, the package %v", all[pkg.ID], counts)
	}
}
