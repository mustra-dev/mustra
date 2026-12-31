package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Playbooks and packages may share a name, and computer groups one that
// differs only in case. A request by that name
// used to take the first one listed; the approver saw only the shared name.
func TestMCPRefusesANameThatSeveralShare(t *testing.T) {
	f := newMCPFixture(t)
	ctx := auth.WithUser(f.ctx, f.requester)
	name := idgen.New("Shared ")
	var pbs, pkgs, groups []string
	for i, n := range []string{name, strings.ToUpper(name), name} {
		pb, pkg, g := idgen.New("pb-"), idgen.New("sw-"), idgen.New("grp-")
		if err := f.st.UpsertPlaybook(f.ctx, store.Playbook{ID: pb, Name: n, Enabled: true, Steps: json.RawMessage(`[{"kind":"patch"}]`), UpdatedBy: "test"}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: pkg, Kind: store.KindSoftware, Name: n, Enabled: true, Source: "manual",
			Commands: map[string]store.SoftwareOps{"linux": {Install: "true"}}, CreatedBy: "test"}); err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			n = strings.ToLower(name) // group names are unique as spelled
		}
		if _, err := f.st.UpsertComputerGroup(f.ctx, store.ComputerGroup{ID: g, Name: n, Kind: "static", MatchMode: "all", MemberIDs: []string{f.agent}, CreatedBy: "test"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = f.st.DeletePlaybook(context.Background(), pb)
			_ = f.st.DeleteSoftwarePackage(context.Background(), pkg)
			_, _, _ = f.st.DeleteComputerGroupAndOrphans(context.Background(), g)
		})
		pbs, pkgs, groups = append(pbs, pb), append(pkgs, pkg), append(groups, g)
	}
	f.s.invalidateAccess()
	before := len(f.pending())
	refused := func(tool, args string, ids []string, others ...string) {
		t.Helper()
		res := f.call(ctx, tool, args)
		if text := toolText(res); res["isError"] != true || !strings.Contains(text, ids[0]) || !strings.Contains(text, ids[2]) || slices.ContainsFunc(others, func(id string) bool { return strings.Contains(text, id) }) {
			t.Errorf("%s %s: %s", tool, args, text)
		}
	}
	agent := `"agent_ids":["` + f.agent + `"]`
	refused("request_playbook_run", `{"playbook":"`+name+`",`+agent+`}`, pbs, pbs[1])
	refused("request_package_deployment", `{"package":"`+name+`","operation":"install",`+agent+`}`, pkgs, pkgs[1])
	refused("request_package_deployment", `{"package":"`+pkgs[0]+`","operation":"install","group":"`+strings.Replace(name, "Shared", "sHared", 1)+`"}`, groups)
	if n := len(f.pending()); n != before {
		t.Errorf("%d requests were filed", n-before)
	}
	// By ID, or by the one spelling only one has.
	for _, id := range []string{pkgs[2], strings.ToUpper(name)} {
		if res := f.call(ctx, "request_package_deployment", `{"package":"`+id+`","operation":"install",`+agent+`}`); res["isError"] == true {
			t.Errorf("%s: %s", id, toolText(res))
		}
	}
}
