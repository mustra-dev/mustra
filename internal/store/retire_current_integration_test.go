package store

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Drafts are not always published in the order they were written. Retiring an
// old version then made the one written last current again, and everything
// that follows the package's current version installed that.
func TestRetiringAnOldVersionKeepsTheCurrentOne(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	pkgID, rev := idgen.New("sw-"), idgen.New("rev-")+"-"
	if _, err := s.UpsertSoftwarePackage(ctx, SoftwarePackage{ID: pkgID, Name: "Order", Kind: KindSoftware, Commands: map[string]SoftwareOps{}}); err != nil {
		t.Fatal(err)
	}
	def := proto.DeployDefinition{Version: 1, Kind: "software"}
	for _, id := range []string{"old", "next", "hotfix"} { // written in this order
		if _, err := s.SaveDeployDraft(ctx, proto.DeployRevision{ID: rev + id, PackageID: pkgID, Label: id, Definition: def}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"old", "hotfix", "next"} { // and published in this one
		if err := s.PublishDeployRevision(ctx, proto.DeployRevision{ID: rev + id, PackageID: pkgID, Label: id, Definition: def}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ retire, current string }{{"old", "next"}, {"next", "hotfix"}, {"hotfix", "hotfix"}} {
		if err := s.RetireDeployRevision(ctx, rev+c.retire, false, "", "test"); err != nil {
			t.Fatal(err)
		}
		pkg, err := s.GetSoftwarePackage(ctx, pkgID)
		if err != nil || pkg.DeployRevision != rev+c.current {
			t.Fatalf("after retiring %s: current is %s, want %s (%v)", c.retire, pkg.DeployRevision, c.current, err)
		}
	}
}
