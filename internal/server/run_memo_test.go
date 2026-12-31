package server

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestRunMemo(t *testing.T) {
	ctx, n := withRunMemo(context.Background()), 0
	ask := func(ctx context.Context, key string, fail error) int {
		v, err := memoized(ctx, key, func() (int, error) { n++; return n, fail })
		if !errors.Is(err, fail) {
			t.Errorf("error %v, want %v", err, fail)
		}
		return v
	}
	ask(ctx, "a", errors.New("broken"))
	if a, b, c := ask(ctx, "a", nil), ask(ctx, "a", nil), ask(ctx, "b", nil); a != 2 || b != 2 || c != 3 {
		t.Errorf("got %d, %d and %d; want a failure asked again, one answer kept, and another for another key", a, b, c)
	}
	m := ctx.Value(runMemoKey{}).(*runMemo)
	m.kept["a"] = runAnswer{value: 2, at: time.Now().Add(-runMemoAge)}
	if a := ask(ctx, "a", nil); a != 4 {
		t.Errorf("an old answer was given: %d", a)
	}
	if a, b := ask(context.Background(), "a", nil), ask(context.Background(), "a", nil); a != 5 || b != 6 {
		t.Errorf("without a run: %d and %d", a, b)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { ask(ctx, "c", nil) })
	}
	wg.Wait()
	if n != 7 {
		t.Errorf("asked %d times", n)
	}
}

// Planning a published package for one endpoint after another decides who
// is in the package's group once, and says no to the same endpoints as the
// applicability list: outside the group, a deleted group, another system.
func TestPlanningARunAsksForItsGroupsOnce(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	pkg, rev := f.published("install")
	agents := map[string]store.AgentRecord{}
	list, err := f.st.ListAgents(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		agents[a.AgentID] = a
	}
	planned := func(ctx context.Context, p store.SoftwarePackage) (out []string) {
		t.Helper()
		def := rev.Definition
		p.DeployDefinition = &def
		rows, _, err := s.applicability(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range f.ids {
			_, err := s.planDeploy(ctx, p, rev, agents[id], deployRequest{Operation: "install"})
			if err == nil {
				out = append(out, id)
			}
			i := slices.IndexFunc(rows, func(r applicabilityRow) bool { return r.AgentID == id })
			if _, memo := ctx.Value(runMemoKey{}).(*runMemo); !memo && (err == nil) != (rows[i].State != stateNotApplicable) {
				t.Errorf("%s planned: %v, listed as %s (%s)", id, err, rows[i].State, rows[i].Reason)
			}
		}
		return out
	}
	if got := planned(ctx, pkg); !slices.Equal(got, f.ids) {
		t.Errorf("without groups: %v", got)
	}
	g, err := f.st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: idgen.New("scope "), Kind: "dynamic", MatchMode: "any",
		Rules: []groups.Rule{{Field: "agent_id", Op: groups.OpEquals, Value: f.ids[0]}, {Field: "agent_id", Op: groups.OpEquals, Value: f.ids[1]}}})
	if err != nil {
		t.Fatal(err)
	}
	pkg.GroupIDs = []string{g.ID}
	run := withRunMemo(ctx)
	if got := planned(run, pkg); !slices.Equal(got, f.ids[:2]) {
		t.Errorf("in the group: %v", got)
	}
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if got := planned(run, pkg); !slices.Equal(got, f.ids[:2]) {
		t.Errorf("the run asked again: %v", got)
	}
	if got := planned(ctx, pkg); len(got) != 0 {
		t.Errorf("a deleted group covers %v", got)
	}
	pkg.GroupIDs = nil
	rev.Definition.Variants[0].OS = "windows"
	if got := planned(ctx, pkg); len(got) != 0 {
		t.Errorf("a Windows package planned for %v", got)
	}
}
