package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestCarrierApplication(t *testing.T) {
	apps := []proto.InstalledApp{{Name: "7-Zip 24.08 (x64)", Version: "24.08"}, {Name: "Example Reporting Server", Version: "8.1.2"},
		{Name: "Example", Version: "1"}, {Name: "Slack", Version: "4.41"}, {Name: "gitlab", Version: "17.1"}}
	for _, c := range []struct {
		os, path, owner, name string
		found                 bool
	}{
		{"windows", `C:\Program Files\7-Zip\lib\a.jar`, "", "7-Zip 24.08 (x64)", true},
		{"windows", `C:\Program Files\Example\Example Reporting Server\lib\a.jar`, "", "Example Reporting Server", true},
		{"windows", `C:/Program Files (x86)/Example Reporting Server/war/x.war!/WEB-INF/lib/a.jar`, "", "Example Reporting Server", true},
		{"windows", `C:\Users\u\AppData\Local\Programs\slack\resources\a.js`, "", "Slack", true},
		{"windows", `C:\Program Files\Example Reports\a.jar`, "", `C:\Program Files\Example Reports`, false},
		{"windows", `D:\tools\a.jar`, `D:\tools`, `D:\tools`, false},
		{"darwin", "/Applications/Slack.app/Contents/Resources/a.js", "", "Slack", true},
		{"darwin", "/Applications/Other.app/Contents/a.js", "", "/Applications/Other.app", false},
		{"linux", "/opt/gitlab/embedded/lib/a.gem", "", "gitlab", true},
		{"linux", "/opt/a.jar", "", "/opt/a.jar", false},
		{"linux", "/srv/app/node_modules/x/package.json", "/srv/app", "/srv/app", false},
	} {
		if got, found := carrierApplication(c.os, c.path, c.owner, apps); got.Name != c.name || found != c.found {
			t.Errorf("%s: %q %v, want %q %v", c.path, got.Name, found, c.name, c.found)
		}
	}
}

// The applications that carry a vulnerable library are named with their
// versions and the update on offer; copies without an open finding are not.
func TestRemediationApplications(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	lib, vuln, product := idgen.New("lib-"), idgen.New("GHSA-"), idgen.New("Product ")
	if err := f.st.UpsertVulnDetails(ctx, []store.VulnDetail{{VulnID: vuln, Severity: "critical", FixedVersions: map[string]string{lib: "2.17.1"}}}); err != nil {
		t.Fatal(err)
	}
	put := func(id string, sensor proto.SensorKind, v any) {
		t.Helper()
		raw, _ := json.Marshal(v)
		if err := f.st.UpsertSensorData(ctx, id, string(sensor), time.Now(), raw); err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range f.ids {
		path, version := "/opt/"+product+"/lib/a.jar", "2.14.1"
		if i == 2 {
			path = "/srv/own/a.jar"
		}
		if err := f.st.ReplaceAgentSBOM(ctx, store.SBOMScan{AgentID: id, ScannedAt: time.Now(), ReceivedAt: time.Now()}, []store.SBOMComponentRow{
			{AgentID: id, Ecosystem: "Maven", Name: lib, Version: version, Path: path, Owner: "/srv/own"},
			{AgentID: id, Ecosystem: "Maven", Name: lib, Version: "2.17.1", Path: "/opt/fixed/a.jar"},
			{AgentID: id, Ecosystem: "Maven", Name: lib, Version: version, Path: "/usr/share/java/a.jar", Managed: "os"}}); err != nil {
			t.Fatal(err)
		}
		if err := f.st.ReplaceAgentVulnerabilities(ctx, id, []store.AgentVulnerability{{AgentID: id, PackageName: lib, PackageVersion: version,
			VulnID: vuln, Severity: "critical", CheckedAt: time.Now(), Source: vulnSourceSBOM, Ecosystem: "Maven"}}); err != nil {
			t.Fatal(err)
		}
		put(id, proto.SensorInstalledApps, []proto.InstalledApp{{Name: product, Version: []string{"8.1", "8.2", "8.1"}[i]}})
	}
	put(f.ids[0], proto.SensorPatches, []proto.PatchInfo{{Name: product, NewVersion: "8.3"}})

	get := func(name string) remediationApplicationsResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		s.handleRemediationApplications(rec, httptest.NewRequest("GET", "/?package="+url.QueryEscape(name), nil))
		var out remediationApplicationsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}
	got := get(lib)
	if !slices.Equal(got.FixedVersions, []string{"2.17.1"}) || len(got.Applications) != 2 || got.More {
		t.Fatalf("%+v", got)
	}
	a, b := got.Applications[0], got.Applications[1]
	if a.Name != product || !a.Installed || len(a.AgentIDs) != 2 || !slices.Equal(a.Versions, []string{"8.1", "8.2"}) ||
		!slices.Equal(a.ComponentVersions, []string{"2.14.1"}) || a.UpdateVersion != "8.3" {
		t.Errorf("installed: %+v", a)
	}
	if b.Name != "/srv/own" || b.Installed || !slices.Equal(b.AgentIDs, f.ids[2:]) || b.UpdateVersion != "" {
		t.Errorf("folder: %+v", b)
	}
	if got := get("nothing-" + lib); len(got.Applications) != 0 {
		t.Errorf("an unknown component: %+v", got)
	}
}
