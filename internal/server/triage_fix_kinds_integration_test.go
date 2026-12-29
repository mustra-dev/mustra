package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

func (f *enforceQuarantineFixture) triageItem(agentID string) string {
	f.t.Helper()
	w := f.route(f.user(auth.PermFleetRead, auth.PermAlertsTriage), "POST /api/triage/items", "", `{"title":"it broke","agent_id":"`+agentID+`"}`)
	var out triageItemResponse
	if w.Code >= 300 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		f.t.Fatalf("file an item: %d %s", w.Code, w.Body)
	}
	return out.Item.ID
}

func (f *enforceQuarantineFixture) enforced() []string {
	f.sent.mu.Lock()
	defer f.sent.mu.Unlock()
	return slices.Clone(f.sent.to)
}

const (
	fixRoute     = "POST /api/triage/items/{id}/fix"
	previewRoute = "POST /api/triage/items/{id}/similar/preview"
	similarRoute = "POST /api/triage/items/{id}/similar"
)

// An Enforce run from triage goes to the item's endpoint, and then to those
// of a group that the policy targets anyway, named, and once approved.
func TestTriageEnforceFixThenSimilar(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	op := f.user(auth.PermFleetRead, auth.PermAlertsTriage, auth.PermDeployManage)
	b, c, outside := f.current(f.online("b")), f.current(f.online("c")), f.current(f.online("outside"))
	p := f.policy(f.staticGroup(f.agent, b, c), "")
	item := f.triageItem(f.agent)

	f.result.State = "remediated"
	w := f.route(op, fixRoute, item, `{"kind":"enforce","policy_id":"`+p.ID+`","agent_ids":["`+b+`"]}`)
	var fixed triageFixResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &fixed) != nil {
		t.Fatalf("fix: %d %s", w.Code, w.Body)
	}
	if to := f.enforced(); len(to) != 1 || !reached(to, f.agent) || fixed.Fix.Outcome != "succeeded" {
		t.Fatalf("ran on %v: %+v", to, fixed.Fix)
	}
	f.sent.take()

	similar := func(group, extra string) string {
		return `{"fix_id":"` + fixed.Fix.ID + `","group_id":"` + group + `"` + extra + `}`
	}
	// The group reaches further than the policy; the policy wins.
	wide := f.staticGroup(f.agent, b, c, outside)
	w = f.route(op, previewRoute, item, similar(wide, ""))
	var pv triageSimilarPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &pv) != nil {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	if len(pv.Endpoints) != 2 || pv.NotTargeted != 1 || !strings.Contains(strings.Join(pv.Runs, "\n"), "Linux: true") {
		t.Fatalf("preview %+v", pv)
	}
	if w = f.route(op, previewRoute, item, similar(f.staticGroup(outside), "")); w.Code != http.StatusBadRequest {
		t.Errorf("a group the policy does not target: %d", w.Code)
	}
	empty := f.staticGroup()
	if w = f.route(op, previewRoute, item, similar(empty, "")); w.Code != http.StatusBadRequest {
		t.Errorf("an empty group: %d", w.Code)
	}
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(f.ctx, empty); err != nil {
		t.Fatal(err)
	}
	if w = f.route(op, similarRoute, item, similar(empty, "")); w.Code != http.StatusConflict {
		t.Errorf("a deleted group: %d", w.Code)
	}
	// Not what was looked at.
	if w = f.route(op, similarRoute, item, similar(wide, `,"agent_ids":["`+b+`"]`)); w.Code != http.StatusConflict {
		t.Errorf("a changed group: %d %s", w.Code, w.Body)
	}
	w = f.route(op, similarRoute, item, similar(wide, `,"agent_ids":["`+c+`","`+b+`"]`))
	var asked triageSimilarResponse
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &asked) != nil {
		t.Fatalf("similar: %d %s", w.Code, w.Body)
	}
	if to := f.enforced(); len(to) != 0 {
		t.Fatalf("ran before approval: %v", to)
	}
	if w = f.route(f.approver, "POST /api/approvals/{id}/decide", asked.RequestID, `{"decision":"approve"}`); w.Code != 200 {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	eventually(t, "the approved run", func() bool { return len(f.enforced()) == 2 })
	if to := f.enforced(); !reached(to, b) || !reached(to, c) {
		t.Errorf("ran on %v", to)
	}
	// The policy runs once at a time, and the approved run is still
	// recording what it got.
	eventually(t, "the approved run to end", func() bool {
		if !f.s.runs.claim("enforce:" + p.ID) {
			return false
		}
		f.s.runs.release("enforce:" + p.ID)
		return true
	})
	f.sent.take()

	// What cannot fix anything is refused before it runs.
	deployer := f.user(auth.PermFleetRead, auth.PermAlertsTriage)
	body := `{"kind":"enforce","policy_id":"` + p.ID + `"}`
	if w = f.route(deployer, fixRoute, item, body); w.Code != http.StatusForbidden {
		t.Errorf("without deploy.manage: %d", w.Code)
	}
	report := f.stored(p.ID)
	report.Mode = "report"
	if err := f.st.UpsertEnforcePolicy(f.ctx, report); err != nil {
		t.Fatal(err)
	}
	if w = f.route(op, fixRoute, item, body); w.Code != http.StatusConflict {
		t.Errorf("a policy in report mode: %d", w.Code)
	}
	report.Mode = "enforce"
	if err := f.st.UpsertEnforcePolicy(f.ctx, report); err != nil {
		t.Fatal(err)
	}
	f.result.State = "failed"
	w = f.route(op, fixRoute, item, body)
	if json.Unmarshal(w.Body.Bytes(), &fixed) != nil || fixed.Fix.Outcome != "failed" {
		t.Errorf("a failed run reads %+v", fixed.Fix)
	}
	if w = f.route(op, previewRoute, item, similar(wide, "")); w.Code != http.StatusConflict {
		t.Errorf("a failed fix can be repeated: %d", w.Code)
	}
	f.sent.take()
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(f.ctx, p.GroupID); err != nil {
		t.Fatal(err)
	}
	if w = f.route(op, fixRoute, item, body); w.Code != http.StatusConflict || len(f.enforced()) != 0 {
		t.Errorf("a policy whose group is gone: %d", w.Code)
	}
}

// The run route itself: named endpoints narrow the policy's targets.
func TestEnforceRunOnNamedEndpoints(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	b, outside := f.current(f.online("b")), f.current(f.online("outside"))
	p := f.policy(f.staticGroup(f.agent, b), "")
	const run = "POST /api/enforce/policies/{id}/run"
	for body, want := range map[string]int{
		`{"agent_ids":[]}`:                       http.StatusBadRequest,
		`{"agent_ids":[" "]}`:                    http.StatusBadRequest,
		`{"agent_ids":"x`:                        http.StatusBadRequest,
		`{"agent_ids":["` + outside + `"]}`:      http.StatusConflict,
		`{"agent_ids":["` + b + `","agt-gone"]}`: http.StatusOK,
	} {
		f.sent.take()
		w := f.route(f.author, run, p.ID, body)
		if w.Code != want {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
		if to := f.enforced(); want != 200 && len(to) != 0 || want == 200 && (len(to) != 1 || !reached(to, b)) {
			t.Errorf("%s reached %v", body, to)
		}
	}
	scoped := f.scopedUser(f.staticGroup(f.agent), auth.PermFleetRead, auth.PermDeployManage)
	f.sent.take()
	if w := f.route(scoped, run, p.ID, `{"agent_ids":["`+b+`"]}`); w.Code != http.StatusForbidden || len(f.enforced()) != 0 {
		t.Errorf("outside the caller's rights: %d", w.Code)
	}
	if w := f.route(f.author, run, p.ID, ""); w.Code != 200 || len(f.enforced()) != 2 {
		t.Errorf("without a list: %d, reached %v", w.Code, f.enforced())
	}
}

// Patches from triage install what was chosen, only where it is pending,
// and still wait for a maintenance window.
func TestTriagePatchFixThenSimilar(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	op := f.user(auth.PermFleetRead, auth.PermAlertsTriage, auth.PermPatchesManage)
	b := f.current(f.online("b"))
	for _, id := range []string{f.agent, b} {
		raw, _ := json.Marshal([]proto.PatchInfo{{Name: "openssl"}, {Name: "vim"}})
		if err := f.st.UpsertSensorData(f.ctx, id, string(proto.SensorPatches), time.Now(), raw); err != nil {
			t.Fatal(err)
		}
	}
	item := f.triageItem(f.agent)
	if w := f.route(op, fixRoute, item, `{"kind":"patches","patches":[" "]}`); w.Code != http.StatusBadRequest {
		t.Errorf("names that name nothing: %d", w.Code)
	}
	deployer := f.user(auth.PermFleetRead, auth.PermAlertsTriage, auth.PermDeployManage)
	if w := f.route(deployer, fixRoute, item, `{"kind":"patches"}`); w.Code != http.StatusForbidden {
		t.Errorf("without patches.manage: %d", w.Code)
	}
	f.sent.take()
	w := f.route(op, fixRoute, item, `{"kind":"patches","patches":["openssl"]}`)
	var fixed triageFixResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &fixed) != nil || fixed.Fix.RunID == "" {
		t.Fatalf("fix: %d %s", w.Code, w.Body)
	}
	acts, err := f.st.ActionsForRun(f.ctx, fixed.Fix.RunID)
	if err != nil || len(acts) != 1 || acts[0].AgentID != f.agent || !strings.Contains(acts[0].Summary, "openssl") {
		t.Fatalf("actions %+v %v", acts, err)
	}
	if err := f.st.FinishAgentAction(f.ctx, f.agent, acts[0].ID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}
	group := f.staticGroup(f.agent, b)
	body := `{"fix_id":"` + fixed.Fix.ID + `","group_id":"` + group + `"}`
	w = f.route(op, previewRoute, item, body)
	var pv triageSimilarPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &pv) != nil || len(pv.Endpoints) != 1 || pv.Endpoints[0].AgentID != b ||
		!strings.Contains(pv.Endpoints[0].Detail, "openssl") || strings.Contains(pv.Endpoints[0].Detail, "vim") {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	if w = f.route(deployer, similarRoute, item, body); w.Code != http.StatusForbidden {
		t.Errorf("asked without patches.manage: %d", w.Code)
	}
	if w = f.route(op, similarRoute, item, body); w.Code != http.StatusAccepted {
		t.Fatalf("similar: %d %s", w.Code, w.Body)
	}
	var asked triageSimilarResponse
	_ = json.Unmarshal(w.Body.Bytes(), &asked)
	apr, err := f.st.GetApprovalRequest(f.ctx, asked.RequestID)
	if err != nil || apr == nil || apr.Module != "patches" || !slices.Equal(apr.AgentIDs, []string{b}) {
		t.Fatalf("approval %+v %v", apr, err)
	}
	var parked parkedRequest
	var call deployPatchesRequest
	if json.Unmarshal(apr.Body, &parked) != nil || json.Unmarshal(parked.Body, &call) != nil || call.OverrideWindows ||
		!slices.Equal(call.TargetAgents, []string{b}) || !slices.Equal(call.OnlyPackages[b], []string{"openssl"}) {
		t.Errorf("the approved call would be %s", parked.Body)
	}
}
