package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func (f *rightsFixture) plan() string {
	f.t.Helper()
	p, err := f.st.UpsertDeploymentPlan(f.ctx, store.DeploymentPlan{ID: idgen.New("plan-"), Name: "rights", Kind: "custom",
		Rings: []store.Ring{{Name: "All", Percent: 100}}, CreatedBy: "test"})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteDeploymentPlan(ctx, p.ID) })
	return p.ID
}

const rightsPolicy = `"name":"rights","settings":[{"name":"x","rules":["c:true"],"remediate_linux":"true"}]`

func TestEnforcePolicyChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	const put, reset, rollout, del = "PUT /api/enforce/policies/{id}", "POST /api/enforce/policies/{id}/reset",
		"POST /api/enforce/policies/{id}/rollout", "DELETE /api/enforce/policies/{id}"
	mineBody, plan := `{"group_id":"`+f.mineGroup+`",`+rightsPolicy+`}`, `{"plan_id":"`+f.plan()+`"}`

	theirs := reportPolicy(t, f.st, f.bothGroup)
	f.refused("take it over", put, mineBody, "id", theirs.ID)
	f.refused("take it over by the ID in the body", "POST /api/enforce/policies", `{"ID":"`+theirs.ID+`",`+mineBody[1:])
	f.refused("reset it", reset, "", "id", theirs.ID)
	f.refused("promote it to enforce", rollout, plan, "id", theirs.ID)
	f.refused("delete it", del, "", "id", theirs.ID)
	if p, err := f.st.GetEnforcePolicy(f.ctx, theirs.ID); err != nil || p == nil || p.GroupID != f.bothGroup {
		t.Errorf("the policy is now %+v (%v)", p, err)
	}

	own := reportPolicy(t, f.st, f.mineGroup)
	f.allowed("edit my own", put, mineBody, "id", own.ID)
	f.allowed("edit my own by the ID in the body", "POST /api/enforce/policies", `{"id":"`+own.ID+`",`+mineBody[1:])
	f.allowed("reset my own", reset, "", "id", own.ID)
	f.allowed("promote my own", rollout, plan, "id", own.ID)
	f.allowed("delete my own", del, "", "id", own.ID)
	if w := f.send(put, mineBody, "id", "enf-none"); w.Code != http.StatusNotFound {
		t.Errorf("an update of a policy that is not there: %d %q", w.Code, w.Body)
	}
	if w := f.send("POST /api/enforce/policies", `{"id":"enf-none",`+mineBody[1:]); w.Code >= 300 {
		t.Errorf("a new policy under a chosen ID: %d %q", w.Code, w.Body)
	}
	f.after(func(ctx context.Context) { _ = f.st.DeleteEnforcePolicy(ctx, "enf-none") })

	// The action group binds an administrator who puts a policy to work. It
	// does not keep one alive: they can still take the policy back.
	_, err := f.st.UpsertActionGroup(f.ctx, store.ActionGroup{Module: "enforce", GroupIDs: []string{f.mineGroup}, Enabled: true, UpdatedBy: "test"})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteActionGroup(ctx, "enforce") })
	f.s.invalidateAccess()
	f.op = f.user(auth.PermFleetRead, auth.PermDeployManage)
	if w := f.send(rollout, plan, "id", theirs.ID); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "action group") {
		t.Errorf("promote outside the action group: %d %q", w.Code, w.Body)
	}
	f.allowed("narrow it to the action group", put, mineBody, "id", theirs.ID)
	f.allowed("delete it", del, "", "id", theirs.ID)
}

// Resuming a rollout sends it to its next ring, and aborting one stops it for
// everybody in it.
func TestRolloutChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	halted := func(kind, source string, author *store.User, agents ...string) string {
		f.t.Helper()
		params, _ := json.Marshal(patchRolloutParams{TargetAgents: agents})
		payload, _ := json.Marshal(softwareRolloutPayload{AgentIDs: agents})
		if kind != "software" {
			payload = nil
		}
		ro, err := f.st.CreateRingRollout(f.ctx, store.RingRollout{ID: idgen.New("ro-"), Kind: kind, SourceID: source, SourceName: "rights",
			Status: "halted", Params: params, Payload: payload, CreatedBy: author.Username, Rings: []store.RolloutRing{
				{Ring: store.Ring{Name: "Pilot", Percent: 1}, State: "failed", AgentIDs: agents[:1]},
				{Ring: store.Ring{Name: "Rest", Percent: 99}, State: "pending"}}})
		f.must(err)
		f.after(func(context.Context) { f.sql(`DELETE FROM ring_rollouts WHERE id = $1`, ro.ID) })
		return ro.ID
	}
	source := func(kind, group string) string {
		if kind == "enforce" {
			return reportPolicy(t, f.st, group).ID
		}
		return idgen.New("src-")
	}
	for kind, path := range map[string]string{"patch": "patches", "software": "software", "enforce": "enforce"} {
		for _, verb := range []string{"resume", "abort"} {
			// The ring so far is an endpoint the operator manages; the next is not.
			id := halted(kind, source(kind, f.bothGroup), f.requester, f.mine, f.other)
			f.refused(kind, "POST /api/"+path+"/rollouts/{id}/"+verb, "", "id", id)
			if ro, err := f.st.GetRingRollout(f.ctx, id); err != nil || ro.Status != "halted" {
				t.Errorf("%s of a %s rollout: %+v (%v), want it still halted", verb, kind, ro, err)
			}
		}
		f.allowed("my own "+kind, "POST /api/"+path+"/rollouts/{id}/abort", "", "id", halted(kind, source(kind, f.mineGroup), f.op, f.mine))
	}
}

// What a stored definition reaches is not narrowed by who is online.
func TestRolloutReachCountsOfflineEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	f.sql(`UPDATE agents SET last_heartbeat = now() - interval '2 days' WHERE agent_id = $1`, f.other)
	params, _ := json.Marshal(patchRolloutParams{TargetAgents: []string{f.mine, f.other}})
	ids, err := f.s.rolloutReach(f.ctx, store.RingRollout{Kind: "patch", Params: params, CreatedBy: f.requester.Username})
	if err != nil || !slices.Contains(ids, f.other) {
		t.Errorf("reach %v (%v), want the offline endpoint in it", ids, err)
	}
}
