package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// withoutRoles takes every role from an account that stays active. One with
// no roles has no management rights to be limited by either.
func (f *softwareRolloutFixture) withoutRoles(u *store.User) {
	f.t.Helper()
	mdmTestExec(f.t, `DELETE FROM user_roles WHERE user_id = '`+u.ID+`'`)
}

func (f *softwareRolloutFixture) commandsSent() (n int) {
	for _, id := range f.ids {
		n += f.broker.counts()[id]
	}
	return n
}

// What an account set up to run later stops when the account may no longer
// do it by hand.
func TestStoredWorkStopsWithItsAuthorsPermission(t *testing.T) {
	t.Run("patch schedule", func(t *testing.T) {
		f := newSoftwareRolloutFixture(t)
		s := f.server()
		group := staticGroup(t, f.st, "theirs", f.ids[0])
		who, _ := f.person([]string{group}, auth.PermPatchesManage, auth.PermFleetRead)
		sched := f.createPatchSchedule(s, who, map[string]any{"name": idgen.New("lapsed-"), "target_agents": f.ids[:1], "kind": "daily", "time_of_day": "03:00"})
		f.withoutRoles(who)
		f.fire(s, sched.ID)
		s.runDuePatchSchedules(context.Background())
		if n := f.commandsSent(); n != 0 {
			t.Errorf("%d commands sent", n)
		}
		if f.patchSchedule(sched.ID).Enabled {
			t.Error("the schedule is still on")
		}
		if told := f.notified(sched.Name); len(told) != 1 || !strings.Contains(told[0].Body, auth.PermPatchesManage) {
			t.Errorf("told %+v, want the permission that is missing", told)
		}
		if n := len(f.auditRows("patch_schedule.paused", sched.Name)); n != 1 {
			t.Errorf("%d audit rows, want 1", n)
		}
	})
	t.Run("patch rollout", func(t *testing.T) {
		f := newSoftwareRolloutFixture(t)
		s := f.server()
		who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
		params, _ := json.Marshal(patchRolloutParams{TargetAgents: f.ids, RequestedBy: who.Username})
		r, err := f.st.CreateRingRollout(context.Background(), store.RingRollout{ID: idgen.New("roll-"), Kind: "patch", SourceID: idgen.New("src-"), SourceName: "lapsed",
			Status: "running", CreatedBy: who.Username, Params: params,
			Rings: []store.RolloutRing{{Ring: store.Ring{Name: "Everybody", Percent: 100}, State: "pending", AgentIDs: []string{}}}})
		if err != nil {
			t.Fatal(err)
		}
		f.withoutRoles(who)
		s.stepRollout(context.Background(), r.ID)
		got := f.rollout(r.ID)
		if n := f.commandsSent(); n != 0 || got.Status != "halted" || !strings.Contains(got.HaltReason, auth.PermPatchesManage) {
			t.Errorf("%d commands sent, %s: %s", n, got.Status, got.HaltReason)
		}
	})
	t.Run("scheduled deployment", func(t *testing.T) {
		f := newSoftwareRolloutFixture(t)
		s := f.server()
		who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
		act, rec := f.saveAction(s, who, "POST", "", map[string]any{"name": idgen.New("lapsed-"), "package_id": f.commandPackage(),
			"agent_ids": f.ids[:1], "kind": "daily", "time_of_day": "03:00"})
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Code, rec.Body)
		}
		f.withoutRoles(who)
		if _, _, err := s.fireScheduledAction(context.Background(), act, "schedule"); err == nil || !strings.Contains(err.Error(), auth.PermDeployManage) {
			t.Errorf("fired: %v", err)
		}
		if n := f.commandsSent(); n != 0 {
			t.Errorf("%d commands sent", n)
		}
	})
	t.Run("playbook", func(t *testing.T) {
		f := newSoftwareRolloutFixture(t)
		s := f.server()
		who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
		pb := f.playbookBy(who.Username, staticGroup(t, f.st, "all", f.ids...), `[{"kind":"wait","seconds":1}]`)
		if _, _, err := s.unattendedPlaybookReach(context.Background(), pb, who.Username); err != nil {
			t.Fatalf("with the permission: %v", err)
		}
		f.withoutRoles(who)
		if only, _, err := s.unattendedPlaybookReach(context.Background(), pb, who.Username); err == nil || !strings.Contains(err.Error(), auth.PermDeployManage) {
			t.Errorf("may run on %d endpoints: %v", len(only), err)
		}
	})
	t.Run("reveal rule", func(t *testing.T) {
		f := newSoftwareRolloutFixture(t)
		s := f.server()
		who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
		rule := store.RevealRule{ID: idgen.New("rev-"), Name: "lapsed", Kind: "rule", Enabled: true, CreatedBy: who.Username}
		f.withoutRoles(who)
		if _, _, err := s.dispatchRevealRule(context.Background(), rule, nil, false, false); err == nil || !strings.Contains(err.Error(), auth.PermDeployManage) {
			t.Errorf("dispatched: %v", err)
		}
		// Whoever saves it next takes it over, or it would stay paused.
		if now, err := s.storedAuthor(auth.WithUser(context.Background(), f.author), who.Username); err != nil || now != f.author.Username {
			t.Errorf("saved by %q it runs as %q, %v", f.author.Username, now, err)
		}
	})
	t.Run("network survey", func(t *testing.T) {
		f := newSoftwareRolloutFixture(t)
		s := f.server()
		who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
		n := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: idgen.New("lapsed-"), Enabled: true, AgentIDs: f.ids[:1], Subnets: []string{"10.0.0.0/24"},
			Protocols: []string{proto.NetSurveyModbus}, IntervalHours: 720, PacketsPerSecond: 20, Concurrency: 8, TimeoutMillis: 1000, BudgetSeconds: 60, CreatedBy: who.Username}
		if err := f.st.SaveNetworkSurvey(context.Background(), n); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.st.DeleteNetworkSurvey(context.Background(), n.ID) })
		f.withoutRoles(who)
		s.runDueNetSurveys(context.Background())
		if sent := f.commandsSent(); sent != 0 {
			t.Errorf("%d commands sent", sent)
		}
		if told := f.notified(n.Name); len(told) != 1 || !strings.Contains(told[0].Body, auth.PermDeployManage) {
			t.Errorf("told %+v, want the permission that is missing", told)
		}
		body, _ := json.Marshal(netSurveyRequest{Name: n.Name, Enabled: true, AgentIDs: n.AgentIDs, Subnets: n.Subnets, Protocols: n.Protocols,
			IntervalHours: n.IntervalHours, PacketsPerSecond: n.PacketsPerSecond, AllowOffLink: true})
		r := httptest.NewRequest("PUT", "/api/discover/surveys/"+n.ID, bytes.NewReader(body))
		r.SetPathValue("id", n.ID)
		rec := httptest.NewRecorder()
		s.handleSaveNetSurvey(rec, r.WithContext(auth.WithUser(r.Context(), f.author)))
		if got, err := f.st.GetNetworkSurvey(context.Background(), n.ID); rec.Code != http.StatusOK || err != nil || got.CreatedBy != f.author.Username {
			t.Errorf("saved by %q: %d %s, it runs as %q, %v", f.author.Username, rec.Code, rec.Body, got.CreatedBy, err)
		}
	})
}

// A request approved through an API token runs as whoever asked for it, not
// with what the approver's token may do.
func TestAnApprovalThroughATokenRunsAsTheRequester(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	for name, c := range map[string]struct {
		asker, token []string
		ran          bool
	}{
		"the token may less": {[]string{auth.PermDeployManage}, []string{auth.PermApprovalsDecide}, true},
		"the token may more": {[]string{auth.PermFleetRead}, []string{auth.PermApprovalsDecide, auth.PermDeployManage}, false},
	} {
		asker, _ := f.person(nil, c.asker...)
		body, _ := json.Marshal(parkedRequest{Handler: "deploy.run", Body: json.RawMessage(`{"operation":"nonsense"}`)})
		req := store.ApprovalRequest{ID: idgen.New("apr-"), Module: "deploy", Summary: "x", Method: "POST", Path: "/api/deploy/run", Body: body, RequestedBy: asker.Username}
		until := time.Now().Add(time.Hour)
		req.ExpiresAt = &until
		if err := f.st.CreateApprovalRequest(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if ok, err := f.st.DecideApprovalRequest(context.Background(), req.ID, "approved", "token:x", ""); err != nil || !ok {
			t.Fatal(ok, err)
		}
		ctx := auth.WithToken(auth.WithUser(context.Background(), &store.User{ID: auth.APITokenUserID, Username: "token:x", Active: true}), c.token,
			&auth.TokenInfo{ID: "tok-x", Name: "x", CreatorID: f.author.ID})
		s.runApproved(ctx, req)
		got, _ := f.st.GetApprovalRequest(context.Background(), req.ID)
		// The handler's own refusal of the body is the proof it was reached.
		if reached := strings.Contains(got.Outcome, "invalid operation"); reached != c.ran {
			t.Errorf("%s: %s", name, got.Outcome)
		}
	}
}
