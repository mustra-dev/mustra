package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// The window runs a command package's command and nothing else: no value is
// filled in and no file is fetched. A package that needs either was offered
// all the same, and ran "install-tool --key $(key)" as it stands, or without
// the installer its command starts.
func TestSelfServiceOffersNothingItCannotRun(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	pkg := func(params []store.SoftwareParameter, file bool) string {
		t.Helper()
		p, err := f.st.UpsertSoftwarePackage(ctx, store.SoftwarePackage{ID: idgen.New("sw-"), Kind: store.KindSoftware, Name: idgen.New("tool "),
			Enabled: true, SelfService: true, AllowRequests: true, Commands: map[string]store.SoftwareOps{"linux": {Install: "install-tool --key $(key)"}},
			Parameters: params, Source: "manual", CreatedBy: "test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), p.ID) })
		if file {
			if _, err := f.st.CreatePackageFile(ctx, store.PackageFile{ID: idgen.New("file-"), PackageID: p.ID, Name: "tool.run", SHA256: "00", SizeBytes: 1}); err != nil {
				t.Fatal(err)
			}
		}
		return p.ID
	}
	plain := pkg(nil, false)
	withParam := pkg([]store.SoftwareParameter{{Name: "key", Type: "text", Default: "none"}}, false)
	withFile := pkg(nil, true)

	offered := map[string]bool{}
	for _, it := range s.selfServiceState(ctx, f.ids[0]).Items {
		offered[it.ID] = true
	}
	pkgs, err := f.st.ListSoftwarePackages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	platforms := s.selfServicePlatformsAll(ctx, pkgs)
	for name, c := range map[string]struct {
		id   string
		want bool
	}{"a plain command": {plain, true}, "with a parameter": {withParam, false}, "with a file": {withFile, false}} {
		if offered[c.id] != c.want {
			t.Errorf("%s: offered %v", name, offered[c.id])
		}
		if (len(platforms[c.id]) > 0) != c.want {
			t.Errorf("%s: the console says it is offered on %v", name, platforms[c.id])
		}
		reply := s.handleSelfService(ctx, f.ids[0], proto.SelfServiceRequest{Action: "install", ItemID: c.id})
		if reply.OK != c.want {
			t.Errorf("%s: install answered %+v", name, reply)
		}
	}
}
