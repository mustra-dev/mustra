package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// Two ecosystems can have a package of the same name and version; the
// vulnerability of one was attached to whichever came last.
func TestSBOMExportKeepsEcosystemsApart(t *testing.T) {
	comps := []store.SBOMComponentRow{
		{ComponentID: 1, Ecosystem: "npm", Name: "protobuf", Version: "3.20.0", Path: "/a", Kind: "library"},
		{ComponentID: 2, Ecosystem: "PyPI", Name: "protobuf", Version: "3.20.0", Path: "/b", Kind: "library"},
	}
	for eco, want := range map[string]string{"npm": "component-1", "PyPI": "component-2"} {
		_, vulns := cdxEndpoint(sbomExportEndpoint{Components: comps, Vulns: []store.AgentVulnRow{
			{Ecosystem: eco, PackageName: "protobuf", PackageVersion: "3.20.0", VulnID: "GHSA-x"}}}, "")
		if len(vulns) != 1 || len(vulns[0].Affects) != 1 || vulns[0].Affects[0].Ref != want {
			t.Errorf("a vulnerability in %s's protobuf affects %+v, want %s", eco, vulns, want)
		}
	}
}

// An export without vulnerabilities says there are none, so one that could
// not read them has to fail.
func TestSBOMExportFailsWithoutFindings(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	agents := []store.AgentRecord{{AgentID: f.ids[0]}}
	if _, err := s.sbomExportData(context.Background(), agents, false); err != nil {
		t.Fatal(err)
	}
	f.exec(`ALTER TABLE agent_vulnerabilities RENAME TO agent_vulnerabilities_away`)
	t.Cleanup(func() { f.exec(`ALTER TABLE agent_vulnerabilities_away RENAME TO agent_vulnerabilities`) })
	if _, err := s.sbomExportData(context.Background(), agents, false); err == nil {
		t.Error("exported without saying that the vulnerabilities could not be read")
	}
}
