package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A benchmark's rules run as root wherever it is scanned, so importing one
// is what the permission to run code on endpoints is for.
func TestBenchmarkImportNeedsThePermissionToRunCode(t *testing.T) {
	f := newMCPFixture(t)
	const imp = "POST /api/compliance/import"
	yaml := "policy:\n  id: x\nchecks:\n  - id: 1\n    title: t\n    condition: all\n    rules:\n      - 'c:id -> r:root'\n"
	for name, u := range map[string]*store.User{
		"manage patches":             f.user(auth.PermFleetRead, auth.PermPatchesManage),
		"deploy over one group only": f.scopedUser(f.staticGroup(f.agent), auth.PermFleetRead, auth.PermDeployManage, auth.PermPatchesManage),
	} {
		if w := f.route(u, imp, "", yaml); w.Code != 403 {
			t.Errorf("import with %s: %d %s", name, w.Code, w.Body)
		}
	}
	if p, _ := f.st.GetCompliancePolicy(f.ctx, "imported-imported-policy"); p != nil {
		t.Fatal("a refused import was stored")
	}
	t.Cleanup(func() { _ = f.st.DeleteCompliancePolicy(context.Background(), "imported-imported-policy") })
	if w := f.route(f.user(auth.PermFleetRead, auth.PermDeployManage), imp, "", yaml); w.Code != 200 {
		t.Fatalf("import with deploy.manage: %d %s", w.Code, w.Body)
	}
}
