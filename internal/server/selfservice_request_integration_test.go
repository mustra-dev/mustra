package server

import (
	"context"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// A request was recorded without telling anybody, although the person was
// told that an administrator will review it. And anything on the endpoint
// could ask for a package that is disabled or not offered there.
func TestSelfServiceRequestTellsTheConsole(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	mark := idgen.New("tool ")
	pkg := func(change func(*store.SoftwarePackage)) string {
		t.Helper()
		p := store.SoftwarePackage{ID: idgen.New("sw-"), Kind: store.KindSoftware, Name: mark, Enabled: true, SelfService: true, AllowRequests: true,
			GroupIDs: []string{"grp-nobody"}, Commands: map[string]store.SoftwareOps{"linux": {Install: "true"}}, Source: "manual", CreatedBy: "test"}
		change(&p)
		if _, err := f.st.UpsertSoftwarePackage(ctx, p); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), p.ID) })
		return p.ID
	}
	ask := func(id string) proto.SelfServiceReply {
		return s.handleSelfService(ctx, f.ids[0], proto.SelfServiceRequest{Action: "request", ItemID: id, User: "jsmith", Reason: "for the audit"})
	}
	told := func() (n int, body string) {
		list, _, err := f.st.ListNotifications(ctx, "test", 200)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			if strings.Contains(x.Title, mark) {
				n, body = n+1, x.Body
			}
		}
		return n, body
	}
	for name, id := range map[string]string{
		"disabled":              pkg(func(p *store.SoftwarePackage) { p.Enabled = false }),
		"not in Self Service":   pkg(func(p *store.SoftwarePackage) { p.SelfService = false }),
		"for another platform":  pkg(func(p *store.SoftwarePackage) { p.Commands = map[string]store.SoftwareOps{"windows": {Install: "x"}} }),
		"no requests":           pkg(func(p *store.SoftwarePackage) { p.AllowRequests = false }),
		"available without one": pkg(func(p *store.SoftwarePackage) { p.GroupIDs = nil }),
	} {
		if r := ask(id); r.OK || r.Error == "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if n, _ := told(); n != 0 {
		t.Errorf("%d notifications for refused requests", n)
	}
	id := pkg(func(*store.SoftwarePackage) {})
	for range 2 { // the second is told that it waits
		if r := ask(id); !r.OK {
			t.Fatalf("%+v", r)
		}
	}
	if n, body := told(); n != 1 || !strings.Contains(body, "jsmith on ") || !strings.Contains(body, "for the audit") {
		t.Errorf("%d notifications, %q", n, body)
	}
}
