package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestCompareComponentVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.14.1", "2.17.1", -1},
		{"2.17.1", "2.17.1", 0},
		{"2.17.10", "2.17.9", 1},
		{"v1.2.3", "1.2.3", 0},
		{"1.0", "1.0.1", -1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0", "1.0.0-beta2", 1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"0.0.0-20230101-abcdef", "0.1.0", -1},
		{"v0.3.8+incompatible", "v0.3.8", 0},
		{"2.0.0.Final", "2.0.0.Final", 0},
		{"007", "7", 0},
		{"1.0", "1.0.0", 0},
		{"2", "2.0.0", 0},
		{"0", "0.0.0", 0},
		{"1.0-rc1", "1.0.0", -1},
		{"1.0-rc2", "1.0.0-rc1", 1},
		{"5.3.0.RELEASE", "5.3.0", 0},
		{"5.3.1.RELEASE", "5.3.0", 1},
		{"4.1.100.Final", "4.1.101", -1},
		{"32.0.0-jre", "32.0.0-android", 0},
		{"31.1-jre", "32.0.0-android", -1},
		{"1.1.1w", "1.1.1", 1},
		{"1.1.1w", "1.1.1k", 1},
		{"1.1.1w", "1.1.2", -1},
		{"3.0b2", "3.0", -1},
		{"1.0.post1", "1.0", 1},
		{"1.0.post1", "1.0.1", -1},
		{"1.0.0-SNAPSHOT", "1.0.0", -1},
		{"9.2p1", "9.2", 1},
	}
	for _, c := range cases {
		if got := compareComponentVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := compareComponentVersions(c.b, c.a); got != -c.want {
			t.Errorf("compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestVersionConstraint(t *testing.T) {
	c, err := parseVersionConstraint(">=2.0, < 2.17.1")
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"2.14.1": true, "2.0": true, "2.17.1": false, "1.2.17": false, "2.17.0": true} {
		if c.matches(v) != want {
			t.Errorf("%s: matches %v, want %v", v, !want, want)
		}
	}
	// What a distribution puts before a version is not part of what is asked
	// for, unless it is given.
	for constraint, want := range map[string]bool{">=9.18": true, "<9.18": false, "=1:9.18.24": true, "=2:9.18.24": false} {
		if c, _ := parseVersionConstraint(constraint); c.matches("1:9.18.24") != want {
			t.Errorf("%s matches bind9 1:9.18.24: %v, want %v", constraint, !want, want)
		}
	}
	exact, _ := parseVersionConstraint("2.14.1")
	if !exact.matches("2.14.1") || exact.matches("2.14.2") {
		t.Error("a bare version means exactly that version")
	}
	none, _ := parseVersionConstraint("")
	if len(none) != 0 || !none.matches("anything") {
		t.Error("an empty constraint matches everything")
	}
	if _, err := parseVersionConstraint("<"); err == nil {
		t.Error("an operator without a version is refused")
	}
}

func TestNormalizeSBOMReportBounds(t *testing.T) {
	rep := proto.SBOMReport{Trigger: "evil", Errors: make([]string, 200), Components: []proto.SBOMComponent{
		{Ecosystem: "npm", Name: " lodash ", Version: "4.17.21", PURL: "javascript:alert(1)", Kind: "rootkit", Managed: "whatever", Path: "/x"},
		{Ecosystem: "cargo", Name: "serde", Version: "1.0.0"},
		{Ecosystem: "PyPI", Name: "", Version: "1.0"},
		{Ecosystem: "Maven", Name: strings.Repeat("a", 2000) + "\xff", Version: "1", PURL: "pkg:maven/a/b@1"},
	}}
	raw, _ := json.Marshal(rep)
	out, err := normalizeSBOMReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got proto.SBOMReport
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Components) != 2 {
		t.Fatalf("kept %d components: %+v", len(got.Components), got.Components)
	}
	l := got.Components[0]
	if l.Name != "lodash" || l.PURL != "" || l.Kind != "library" || l.Managed != "" {
		t.Errorf("lodash not cleaned: %+v", l)
	}
	if m := got.Components[1]; len(m.Name) > 512 || !strings.HasPrefix(m.PURL, "pkg:") {
		t.Errorf("maven name not clipped: %d", len(m.Name))
	}
	if len(got.Errors) != sbomMaxErrors || got.Trigger != "" {
		t.Errorf("errors %d, trigger %q", len(got.Errors), got.Trigger)
	}
}

func sbomExportFixture() []sbomExportEndpoint {
	agent := store.AgentRecord{AgentID: "agt-1", Hostname: "web-01", OS: "linux", Platform: "debian", PlatformVersion: "12.5"}
	return []sbomExportEndpoint{{
		Agent: agent,
		Components: []store.SBOMComponentRow{
			{AgentID: "agt-1", ComponentID: 7, Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1",
				PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Path: "/opt/a.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar", Owner: "/opt/a.jar", Kind: "library"},
			{AgentID: "agt-1", ComponentID: 7, Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1",
				PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Path: "/opt/b.jar", Kind: "library"},
			{AgentID: "agt-1", ComponentID: 9, Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
				License: "MIT", Path: "/srv/app/node_modules/lodash", Kind: "library"},
			{AgentID: "agt-1", ComponentID: 11, Ecosystem: "PyPI", Name: "weird", Version: "1", License: "Some Free Text License", Path: "/x"},
		},
		OSPackages: []proto.InstalledApp{{Name: "openssl", Version: "3.0.11-1~deb12u2", Publisher: "Debian"}},
		Vulns: []store.AgentVulnRow{{AgentID: "agt-1", PackageName: "org.apache.logging.log4j:log4j-core", PackageVersion: "2.14.1",
			VulnID: "GHSA-jfh8-c2jp-5v3q", Severity: "critical", Source: "sbom", Ecosystem: "Maven"}},
	}}
}

func TestCycloneDXExportStructure(t *testing.T) {
	doc := buildCycloneDX("web-01", sbomExportFixture(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), false)
	raw, _ := json.Marshal(doc)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if m["bomFormat"] != "CycloneDX" || m["specVersion"] != "1.5" || !strings.HasPrefix(m["serialNumber"].(string), "urn:uuid:") {
		t.Fatalf("header: %v", m)
	}
	if len(doc.Components) != 4 { // three component identities + one OS package
		t.Fatalf("components: %d", len(doc.Components))
	}
	log4j := doc.Components[0]
	if log4j.Group != "org.apache.logging.log4j" || log4j.Name != "log4j-core" || len(log4j.Evidence.Occurrences) != 2 {
		t.Errorf("log4j: %+v", log4j)
	}
	refs := map[string]bool{}
	for _, c := range doc.Components {
		if c.BOMRef == "" || refs[c.BOMRef] || c.Name == "" || c.Type == "" {
			t.Errorf("component missing name/type or duplicate bom-ref: %+v", c)
		}
		refs[c.BOMRef] = true
	}
	if os := doc.Components[3]; os.PURL != "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12.5" {
		t.Errorf("os purl %q", os.PURL)
	}
	if len(doc.Vulnerabilities) != 1 || doc.Vulnerabilities[0].Affects[0].Ref != log4j.BOMRef {
		t.Errorf("vulnerabilities: %+v", doc.Vulnerabilities)
	}
	fleet := buildCycloneDX("fleet", append(sbomExportFixture(), sbomExportFixture()...), time.Now(), true)
	if len(fleet.Components) != 2 || fleet.Components[0].Type != "device" || len(fleet.Components[0].Components) != 4 ||
		fleet.Components[0].Components[0].BOMRef == fleet.Components[1].Components[0].BOMRef {
		t.Errorf("fleet export: %+v", fleet.Components)
	}
}

func TestSPDXExportStructure(t *testing.T) {
	doc := buildSPDX("web-01", sbomExportFixture(), time.Now(), "")
	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" ||
		!strings.HasPrefix(doc.DocumentNamespace, "urn:uuid:") || len(doc.CreationInfo.Creators) == 0 {
		t.Fatalf("header: %+v", doc)
	}
	ids := map[string]bool{}
	for _, p := range doc.Packages {
		if ids[p.SPDXID] || !strings.HasPrefix(p.SPDXID, "SPDXRef-") || p.DownloadLocation == "" {
			t.Errorf("package: %+v", p)
		}
		ids[p.SPDXID] = true
		if strings.Contains(p.LicenseDeclared, " ") && !strings.Contains(p.LicenseDeclared, " AND ") {
			t.Errorf("free-text license kept: %q", p.LicenseDeclared)
		}
	}
	if len(doc.Packages) != 5 { // endpoint + 3 components + 1 OS package
		t.Fatalf("packages: %d", len(doc.Packages))
	}
	for _, r := range doc.Relationships {
		if (r.SPDXElementID != "SPDXRef-DOCUMENT" && !ids[r.SPDXElementID]) || !ids[r.RelatedSPDXElement] {
			t.Errorf("dangling relationship %+v", r)
		}
	}
	if withBase := buildSPDX("web 01", sbomExportFixture(), time.Now(), "https://console.example.com/"); !strings.HasPrefix(withBase.DocumentNamespace, "https://console.example.com/spdx/web-01-") {
		t.Errorf("namespace %q", withBase.DocumentNamespace)
	}
}
