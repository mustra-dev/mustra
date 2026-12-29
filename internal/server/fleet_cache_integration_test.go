package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func putSnapshot(t *testing.T, st *store.Store, agent string, kind proto.SensorKind, at time.Time, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSensorData(context.Background(), agent, string(kind), at, raw); err != nil {
		t.Fatal(err)
	}
}

// The Patches summary is never behind the database, whatever changed since
// the last view: a snapshot (even one carrying the same time), the
// endpoint's name, a job, a failed check, or the endpoint being removed.
// Each answer is what a server that has kept nothing gives.
func TestPatchesSummaryIsNeverStale(t *testing.T) {
	s, st, agent := threatRemediationFixture(t, "1.8.0")
	ctx := context.Background()
	summary := func(s *Server) patchesSummaryResponse {
		t.Helper()
		w := httptest.NewRecorder()
		s.handlePatchesSummary(w, httptest.NewRequest(http.MethodGet, "/api/patches", nil))
		var resp patchesSummaryResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("status %d: %v", w.Code, err)
		}
		return resp
	}
	row := func(step string) *patchAgentSummary {
		t.Helper()
		got := summary(s)
		if want := summary(&Server{logger: s.logger, store: st, live: s.live, syslog: s.syslog}); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: a server that has shown the page before answers differently from a new one", step)
		}
		for i := range got.Agents {
			if got.Agents[i].AgentID == agent {
				return &got.Agents[i]
			}
		}
		return nil
	}
	at := time.Now().UTC().Truncate(time.Second)
	putSnapshot(t, st, agent, proto.SensorPatches, at, []proto.PatchInfo{{Name: "curl"}, {Name: "vim"}})
	if a := row("first view"); a == nil || a.PatchCount != 2 {
		t.Fatalf("first view: %+v", a)
	}
	putSnapshot(t, st, agent, proto.SensorPatches, at, []proto.PatchInfo{{Name: "curl"}})
	if a := row("new snapshot"); a.PatchCount != 1 {
		t.Errorf("new snapshot with the same time: %+v", a)
	}
	if err := st.RecordFacts(ctx, proto.Facts{AgentID: agent, Hostname: "renamed-" + agent, OS: "linux", Arch: "amd64", Platform: "debian"}); err != nil {
		t.Fatal(err)
	}
	if a := row("renamed"); a.Hostname != "renamed-"+agent || a.Distro != "debian" {
		t.Errorf("renamed: %+v", a)
	}
	act := store.AgentAction{ID: idgen.New("act-"), AgentID: agent, Kind: "patch_apply", Summary: "Apply", RequestedBy: "t"}
	if err := st.StartAgentAction(ctx, act); err != nil {
		t.Fatal(err)
	}
	if a := row("job"); a.Patching == "" {
		t.Errorf("open job not shown: %+v", a)
	}
	putSnapshot(t, st, agent, proto.SensorPatchStatus, at.Add(time.Minute), proto.PatchStatus{Error: "no route", CheckedAt: at.Add(time.Minute)})
	if a := row("failed check"); a.CheckError == "" {
		t.Errorf("failed check not shown: %+v", a)
	}
	if err := st.UpsertSensorData(ctx, agent, string(proto.SensorPatches), at, []byte(`{"not": "a list"}`)); err != nil {
		t.Fatal(err)
	}
	if a := row("unusable snapshot"); a == nil || a.PatchCount != 0 || a.CheckError == "" {
		t.Errorf("unusable snapshot: %+v", a)
	}
	if err := st.DeleteAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if a := row("deleted"); a != nil {
		t.Errorf("a deleted endpoint is still listed: %+v", a)
	}
}

// Dashboard panels over patches follow the database too, and one narrowed to
// a computer group does not narrow the shared rows for the next.
func TestDashboardPatchRowsAreCurrentAndUnscoped(t *testing.T) {
	s, st, agent := threatRemediationFixture(t, "1.8.0")
	ctx := context.Background()
	group := store.ComputerGroup{ID: idgen.New("grp-"), Name: "fleet-cache-" + agent, Kind: "static", MemberIDs: []string{agent}}
	if _, err := st.UpsertComputerGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), group.ID) })
	other := idgen.New("agt-")
	if err := st.UpsertOnRegister(ctx, other, proto.AgentInfo{Hostname: other, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), other) })
	putSnapshot(t, st, other, proto.SensorPatches, time.Now(), []proto.PatchInfo{{Name: "curl"}, {Name: "vim"}, {Name: "git"}})
	panel := dashboardPanel{reportSection: reportSection{Source: "patches"}, Chart: "number"}
	count := func(groups []string) int {
		t.Helper()
		d := s.evaluatePanel(withExportMemo(ctx), "", panel, groups, 0)
		if d.Error != "" {
			t.Fatal(d.Error)
		}
		return d.Count
	}
	all := count(nil)
	if n := count([]string{group.ID}); n != 2 {
		t.Errorf("the group's panel counts %d patches, want its endpoint's 2", n)
	}
	if n := count(nil); n != all {
		t.Errorf("the whole fleet counts %d after a narrowed view, %d before", n, all)
	}
	putSnapshot(t, st, other, proto.SensorPatches, time.Now(), []proto.PatchInfo{{Name: "curl"}})
	if n := count(nil); n != all-2 {
		t.Errorf("counts %d after two patches were installed, want %d", n, all-2)
	}
}
