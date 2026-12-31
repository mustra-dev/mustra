package server

import (
	"context"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Self Service ran a command package at once on an endpoint whose maintenance
// window was closed, while Deploy skipped the same package there.
func TestSelfServiceCommandPackageKeepsToTheMaintenanceWindow(t *testing.T) {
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
		if id == command { // one that asks for a parameter is not offered
			pkg.Commands, pkg.Parameters = map[string]store.SoftwareOps{"linux": {Install: "install-tool"}}, nil
		}
		if _, err := f.st.UpsertSoftwarePackage(ctx, *pkg); err != nil {
			t.Fatal(err)
		}
	}
	f.closedWindowFor("deploy", f.ids[0])
	f.closedWindowFor("patch", f.ids[1]) // says nothing about software

	install := func(agentID, item string) proto.SelfServiceReply {
		return s.selfServiceInstall(ctx, agentID, proto.SelfServiceRequest{ItemID: item, User: "sam"})
	}
	if got := install(f.ids[0], command); got.OK || got.Package != "" || got.RunID != "" ||
		!strings.Contains(got.Error, "maintenance window") || !strings.Contains(got.Error, "next opens") {
		t.Errorf("a command package outside the window: %+v", got)
	}
	if got := install(f.ids[0], published); !got.OK || got.Deploy == nil {
		t.Errorf("a published package is queued for the window: %+v", got)
	}
	got := install(f.ids[1], command)
	if !got.OK || got.RunID == "" {
		t.Fatalf("a command package on an endpoint without a deployment window: %+v", got)
	}
	if rows := f.auditRows("software.install", "ringtool "+command); len(rows) != 1 || rows[0].Actor != "self-service:sam" {
		t.Errorf("audit rows of the install: %+v", rows)
	}
}
