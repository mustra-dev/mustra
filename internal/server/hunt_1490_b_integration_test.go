package server

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// The catalog clears the Self Service version of a package when that version
// was retired, and "" is documented as the current one. It was never stored.
func TestSelfServiceVersionPinCanBeCleared(t *testing.T) {
	f := newLeftOutFixture(t)
	id := f.create("/api/software", `{"name":"pin `+f.tag+`","commands":{"linux":{"install":"true"}},"detect":{"app_name":"a"}}`)
	rev, err := f.st.SaveDeployDraft(f.ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: id, Label: "1", CreatedBy: "root",
		Definition: proto.DeployDefinition{Version: 1, Variants: []proto.DeployVariant{{ID: "linux", OS: "linux", Actions: map[string]proto.DeployAction{"install": {}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(f.ctx, *rev); err != nil {
		t.Fatal(err)
	}
	pin := func(body, want string) {
		t.Helper()
		f.save(f.root, "/api/deploy/packages/"+id, body, 200)
		if p, err := f.st.GetSoftwarePackage(f.ctx, id); err != nil || p.SelfServiceRevision != want {
			t.Fatalf("%s: pinned to %q, want %q (%v)", body, p.SelfServiceRevision, want, err)
		}
	}
	pin(`{"description":"d"}`, rev.ID)
	pin(`{"self_service_revision":""}`, "")
	pin(`{"self_service_revision":"`+rev.ID+`"}`, rev.ID)
	// Saving the package in the older form names no version either.
	f.save(f.root, "/api/software/"+id, `{"description":"again"}`, 200)
	if p, _ := f.st.GetSoftwarePackage(f.ctx, id); p.SelfServiceRevision != rev.ID {
		t.Fatalf("an update that says nothing about it unpinned it: %q", p.SelfServiceRevision)
	}
}
