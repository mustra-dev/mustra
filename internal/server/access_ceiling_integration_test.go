package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// cap makes module's action group the endpoints given, until the test ends.
func (f *softwareRolloutFixture) cap(module string, agents ...string) {
	f.t.Helper()
	ctx := context.Background()
	if _, err := f.st.UpsertActionGroup(ctx, store.ActionGroup{Module: module, Enabled: true, UpdatedBy: "test",
		GroupIDs: []string{staticGroup(f.t, f.st, "cap-"+module, agents...)}}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		_, _ = f.st.UpsertActionGroup(ctx, store.ActionGroup{Module: module, UpdatedBy: "test"})
	})
}

// A playbook's step did on an endpoint what its own module may not do there.
func TestPlaybookStepKeepsToItsModulesActionGroup(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	f.cap("deploy", f.ids[1])
	f.cap("patches", f.ids[1])
	f.cap("enforce", f.ids[1])
	f.cap("shell", f.ids[1])
	pkg := f.commandPackage()
	pub, _ := f.publishedPackage()
	policy := f.enforcePolicy()
	target := store.AgentRecord{AgentID: f.ids[0], Hostname: "h", OS: "linux", Arch: "amd64", Online: true}
	for name, step := range map[string]playbookStep{
		"command package":   {Kind: "package", PackageID: pkg},
		"published package": {Kind: "package", PackageID: pub, TimeoutSeconds: 1},
		"patch":             {Kind: "patch", TimeoutSeconds: 1},
		"enforce":           {Kind: "enforce", PolicyID: policy.ID},
		"quarantine":        {Kind: "quarantine"},
	} {
		if status, detail := s.runPlaybookStep(ctx, idgen.New("run-"), step, target, "test"); status != "skipped" || !strings.Contains(detail, "action group") {
			t.Errorf("%s: %s %q", name, status, detail)
		}
	}
	if n := f.broker.counts()[f.ids[0]]; n != 0 {
		t.Errorf("%d commands reached the endpoint", n)
	}
	target.AgentID = f.ids[1]
	if status, detail := s.runPlaybookStep(ctx, idgen.New("run-"), playbookStep{Kind: "package", PackageID: pkg}, target, "test"); status != "succeeded" {
		t.Errorf("inside the action group: %s %q", status, detail)
	}
}

func (f *softwareRolloutFixture) enforcePolicy() store.EnforcePolicy {
	f.t.Helper()
	ctx := context.Background()
	p := store.EnforcePolicy{ID: idgen.New("enf-"), Name: idgen.New("ceiling "), OS: "linux", Enabled: true, Mode: "enforce", CreatedBy: "test", UpdatedBy: "test",
		Settings: json.RawMessage(`[{"id":"set-1","name":"x","rules":["p:x"],"remediate_linux":"true"}]`)}
	if err := f.st.UpsertEnforcePolicy(ctx, p); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteEnforcePolicy(ctx, p.ID) })
	return p
}

// The Enforce action group bound a run somebody started, not the scheduled
// one that comes round every half hour.
func TestScheduledEnforceKeepsToItsActionGroup(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	f.cap("enforce", f.ids[1])
	if _, err := s.runEnforcePolicy(context.Background(), f.enforcePolicy(), "scheduler"); err != nil {
		t.Fatal(err)
	}
	if got := f.broker.counts(); got[f.ids[0]] != 0 || got[f.ids[1]] == 0 {
		t.Errorf("sent to %v; only %s is in the action group", got, f.ids[1])
	}
}

// Self Service installed on endpoints Deploy may never act on.
func TestSelfServiceKeepsToTheDeployActionGroup(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	command := f.commandPackage()
	published, _ := f.publishedPackage()
	for _, id := range []string{command, published} {
		pkg, err := f.st.GetSoftwarePackage(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		pkg.SelfService = true
		if _, err := f.st.UpsertSoftwarePackage(ctx, *pkg); err != nil {
			t.Fatal(err)
		}
	}
	f.cap("deploy", f.ids[1])
	offered := 0
	for _, it := range s.selfServiceState(ctx, f.ids[0]).Items {
		if it.ID != command && it.ID != published {
			continue
		}
		offered++
		if got := s.selfServiceInstall(ctx, f.ids[0], proto.SelfServiceRequest{ItemID: it.ID, User: "u"}); got.OK || !strings.Contains(got.Error, "not allowed") {
			t.Errorf("%s outside the action group: %+v", it.Name, got)
		}
		if got := s.selfServiceInstall(ctx, f.ids[1], proto.SelfServiceRequest{ItemID: it.ID, User: "u"}); !got.OK {
			t.Errorf("%s inside the action group: %+v", it.Name, got)
		}
	}
	if offered == 0 {
		t.Fatal("nothing is offered, so nothing was tested")
	}
}
