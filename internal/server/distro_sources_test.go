package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/server/rpmver"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestDistroPackages(t *testing.T) {
	apps := []proto.InstalledApp{
		// perl-Errno has its own epoch and version; perl's epoch is its source's.
		{Name: "perl-Errno", Version: "1.30-480.el9", Source: "perl", SourceVersion: "5.32.1-480.el9"},
		{Name: "perl-interpreter", Version: "5.32.1-480.el9", Epoch: "4", Source: "perl", SourceVersion: "5.32.1-480.el9"},
		{Name: "openssl-libs", Version: "3.0.7-17.el9_2", Epoch: "1", Source: "openssl", SourceVersion: "3.0.7-17.el9_2", Publisher: "Red Hat, Inc."},
		{Name: "nodejs", Version: "18.20.2-1.module+el9+1", Epoch: "1", Source: "nodejs", SourceVersion: "18.20.2-1.module+el9+1", Module: "nodejs:18"},
		{Name: "npm", Version: "1-1.module+el9+1", Source: "nodejs", SourceVersion: "18.20.2-1.module+el9+1"},
		{Name: "docker-ce", Version: "27.0-1.el9", Epoch: "3", Source: "docker-ce", SourceVersion: "27.0-1.el9", Publisher: "Docker"},
		{Name: "kernel-headers", Version: "5.14.0-1.el9", Source: "kernel", SourceVersion: "5.14.0-1.el9"},
		{Name: "", Version: "1"}, {Name: "x"},
	}
	rhel := distroSourceOf("redhat", "9.4", "amd64")
	packages, reason, others := distroPackages(rhel, apps)
	got := map[string]distroPackage{}
	for _, p := range packages {
		got[p.name] = p
	}
	if len(got) != 4 || got["perl-Errno"].evr != "1.30-480.el9" || got["perl-Errno"].sourceEVR != "4:5.32.1-480.el9" || got["openssl-libs"].evr != "1:3.0.7-17.el9_2" || got["nodejs"].module != "nodejs:18" {
		t.Errorf("%+v", got)
	}
	if !strings.Contains(reason, "1 of its packages") {
		t.Errorf("a package of an unknown module stream is left out without a word: %q", reason)
	}
	if others != "1 installed package is not matched, because no source covers the vendor: Docker (docker-ce)." {
		t.Errorf("another vendor's package is left out without a word: %q", others)
	}
	// Red Hat files by the installed package, Rocky by either, SUSE by source.
	names := func(d distroSource) string {
		var out []string
		for _, k := range got["openssl-libs"].keys(d) {
			out = append(out, k.name)
		}
		slices.Sort(out)
		return strings.Join(slices.Compact(out), " ")
	}
	for platform, want := range map[[2]string]string{{"redhat", "9.4"}: "openssl-libs", {"rocky", "9.4"}: "openssl openssl-libs", {"opensuse-leap", "15.6"}: "openssl"} {
		if got := names(distroSourceOf(platform[0], platform[1], "amd64")); got != want {
			t.Errorf("%v is asked about %q, want %q", platform, got, want)
		}
	}
}

func TestDistroAdvisoryAppliesTo(t *testing.T) {
	const el9 = "Rocky Linux:9"
	pkg := distroPackage{name: "nodejs", module: "nodejs:18"}
	module := func(streams ...string) store.VulnDetail {
		return store.VulnDetail{VulnID: "RLSA-2026:1", CVEIDs: []string{"CVE-2026-1"}, Affected: []store.VulnAffected{
			{Ecosystem: el9, Name: "nodejs", Fixed: "1:20.1.0-1.module+el9+9", Modules: streams}}}
	}
	plain := func(id, fixed string, cves ...string) store.VulnDetail {
		return store.VulnDetail{VulnID: id, CVEIDs: cves, Affected: []store.VulnAffected{{Ecosystem: el9, Name: "nodejs", Fixed: fixed}, {Ecosystem: "Rocky Linux:8", Name: "nodejs", Fixed: "9"}}}
	}
	for _, c := range []struct {
		what    string
		d       store.VulnDetail
		version string
		fixed   string
		ok      bool
	}{
		{"another stream's fix", module("nodejs:20"), "1:18.1.0-1.module+el9+1", "", false},
		{"its own stream's", module("nodejs:18"), "1:18.1.0-1.module+el9+1", "1:20.1.0-1.module+el9+9", true},
		{"a stream not named, by version", module(), "1:18.1.0-1.module+el9+1", "", false},
		{"a module's fix for a package outside of one", module("nodejs:20"), "1:18.1.0-1.el9", "", false},
		{"a backported fix", plain("RLSA-2026:2", "0:1.0-5.el9_3", "CVE-2026-2"), "1.0-5.el9_3.1", "", false},
		{"older than it", plain("RLSA-2026:2", "0:1.0-5.el9_3", "CVE-2026-2"), "1.0-5.el9", "1.0-5.el9_3", true},
		{"the epoch decides", plain("RLSA-2026:2", "1:1.0-1.el9", "CVE-2026-2"), "2.0-1.el9", "1:1.0-1.el9", true},
		{"no fix yet", plain("RLSA-2026:2", "", "CVE-2026-2"), "1.0-1.el9", "", true},
		{"an update that is not about security", plain("RHBA-2026:3", "9"), "1.0-1.el9", "", false},
	} {
		fixed, ok := pkg.appliesTo(c.d, pkgKey{el9, "nodejs", c.version})
		if ok != c.ok || ok && fixed != c.fixed {
			t.Errorf("%s: %q %v, want %q %v", c.what, fixed, ok, c.fixed, c.ok)
		}
	}
}

func TestOncePerFlaw(t *testing.T) {
	d := func(cves ...string) store.VulnDetail { return store.VulnDetail{CVEIDs: cves} }
	arm, amd := oncePerFlaw("CGA-a", d("CVE-2026-1", "CVE-2026-2")), oncePerFlaw("CGA-b", d("CVE-2026-2", "CVE-2026-1"))
	if arm != amd {
		t.Errorf("one flaw, filed once per architecture, counts twice: %q %q", arm, amd)
	}
	if oncePerFlaw("CGA-a", d("CVE-2026-1")) == oncePerFlaw("CGA-b", d("CVE-2026-2")) || oncePerFlaw("CGA-a", d()) == oncePerFlaw("CGA-b", d()) {
		t.Error("two flaws count once")
	}
	if oncePerFlaw("RHSA-1", d("CVE-2026-1")) == oncePerFlaw("RHSA-2", d("CVE-2026-1")) {
		t.Error("two updates of an rpm distribution count once")
	}
}

func TestRunningKernelOnly(t *testing.T) {
	kernels := func() []distroPackage {
		return []distroPackage{{name: "bash", evr: "5"}, {name: "kernel-core", evr: "5.14.0-70.el9"}, {name: "kernel-core", evr: "5.14.0-427.el9"}, {name: "kernel-core", evr: "5.14.0-362.el9"}}
	}
	for running, want := range map[string]string{
		"5.14.0-362.el9.x86_64": "5 5.14.0-362.el9", // not yet restarted into the newest
		"":                      "5 5.14.0-427.el9",
		"6.1.0-custom":          "5 5.14.0-427.el9",
	} {
		var got []string
		for _, p := range runningKernelOnly(kernels(), running) {
			got = append(got, p.evr)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("running %q: %v, want %s", running, got, want)
		}
	}
	suse := []distroPackage{{name: "kernel-default", evr: "6.4.0-150600.23.7.3"}, {name: "kernel-default", evr: "6.4.0-150600.23.70.1"}}
	if got := runningKernelOnly(suse, "6.4.0-150600.23.7-default"); len(got) != 1 || got[0].evr != "6.4.0-150600.23.7.3" {
		t.Errorf("SUSE: %+v", got)
	}
}

type fakeFix struct{ ecosystem, name, fixed string }

type fakeAdvisory struct {
	summary string
	cves    []string
	fixes   []fakeFix
}

// fakeOSV answers as OSV does: by ecosystem and name, for versions below the
// fix. The releases are the ones it has advisories for. Nothing else on the
// internet answers.
func fakeOSV(t *testing.T, advisories map[string]fakeAdvisory, releases ...string) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.osv.dev" {
			return nil, errors.New("unreachable")
		}
		w := httptest.NewRecorder()
		if !strings.HasSuffix(r.URL.Path, "/querybatch") {
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			a, ok := advisories[id]
			if !ok {
				http.Error(w, "{}", http.StatusNotFound)
				return w.Result(), nil
			}
			affected := []any{}
			for _, f := range a.fixes {
				affected = append(affected, map[string]any{"package": map[string]string{"ecosystem": f.ecosystem, "name": f.name},
					"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": f.fixed}}}}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "summary": a.summary, "upstream": a.cves, "affected": affected})
			return w.Result(), nil
		}
		var req struct {
			Queries []struct {
				Version string
				Package struct{ Name, Ecosystem string }
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := []any{}
		for _, q := range req.Queries {
			found := []map[string]string{}
			if q.Package.Name == "curl" && slices.Contains(releases, q.Package.Ecosystem) {
				for i := range coveredReleaseFindings {
					found = append(found, map[string]string{"id": fmt.Sprint("P-", i)})
				}
			}
			for id, a := range advisories {
				if slices.ContainsFunc(a.fixes, func(f fakeFix) bool {
					return f.ecosystem == q.Package.Ecosystem && f.name == q.Package.Name && rpmver.Compare(q.Version, f.fixed) < 0
				}) {
					found = append(found, map[string]string{"id": id})
				}
			}
			results = append(results, map[string]any{"vulns": found})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		return w.Result(), nil
	})
	t.Cleanup(func() { http.DefaultTransport = old })
}

const el9BaseOS = "Red Hat:enterprise_linux:9::baseos"

// rpmFixture is a server whose vulnerability sources know Red Hat 9 and Rocky 9.
func rpmFixture(t *testing.T) (*mcpFixture, map[string]fakeAdvisory) {
	f := newMCPFixture(t)
	f.s.debsec = debsec.NewIndex()
	advisories := map[string]fakeAdvisory{
		"RHSA-2026:0001": {"Important: openssl security update", []string{"CVE-2026-0001"}, []fakeFix{{el9BaseOS, "openssl-libs", "1:3.5.0-1.el9_7"}, {"Rocky Linux:9", "openssl", "1:3.5.0-1.el9_7"}}},
		"RHSA-2026:0002": {"Moderate: openssl security update", []string{"CVE-2026-0002"}, []fakeFix{{el9BaseOS, "openssl-libs", "1:3.5.0-2.el9_7"}}},
		// The same as 0001 for those who stay on 9.4.
		"RHSA-2026:0003": {"Important: openssl security update", []string{"CVE-2026-0001"}, []fakeFix{{"Red Hat:rhel_eus:9.4::baseos", "openssl-libs", "1:3.0.7-28.el9_4"}}},
		"RHBA-2026:0004": {"openssl bug fix update", nil, []fakeFix{{el9BaseOS, "openssl-libs", "1:3.9.9-1.el9"}}},
	}
	fakeOSV(t, advisories, el9BaseOS, "Rocky Linux:9", "Debian:12")
	return f, advisories
}

func (f *mcpFixture) linuxHost(platform, version string, apps ...proto.InstalledApp) string {
	f.t.Helper()
	id := idgen.New("agt-")
	if err := f.st.UpsertOnRegister(f.ctx, id, proto.AgentInfo{Hostname: platform + "-" + id, OS: "linux"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteAgent(f.ctx, id) })
	c, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close(f.ctx)
	if _, err := c.Exec(f.ctx, `UPDATE agents SET platform = $2, platform_version = $3 WHERE agent_id = $1`, id, platform, version); err != nil {
		f.t.Fatal(err)
	}
	f.installed(id, apps...)
	return id
}

func (f *mcpFixture) installed(agent string, apps ...proto.InstalledApp) {
	f.t.Helper()
	c, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close(f.ctx)
	raw, _ := json.Marshal(apps)
	if _, err := c.Exec(f.ctx, `INSERT INTO agent_sensor_data (agent_id, sensor, collected_at, data) VALUES ($1, 'installed_apps', now(), $2)
ON CONFLICT (agent_id, sensor) DO UPDATE SET data = EXCLUDED.data`, agent, string(raw)); err != nil {
		f.t.Fatal(err)
	}
}

func opensslLibs(release, epoch string) proto.InstalledApp {
	return proto.InstalledApp{Name: "openssl-libs", Version: "3.0.7-" + release, Epoch: epoch, Source: "openssl", SourceVersion: "3.0.7-" + release}
}

func TestVulnScanOfRPMHosts(t *testing.T) {
	f, _ := rpmFixture(t)
	rhel := f.linuxHost("redhat", "9.4", opensslLibs("27.el9_4", "1"))
	eus := f.linuxHost("redhat", "9.4", opensslLibs("28.el9_4", "1"))
	rocky := f.linuxHost("rocky", "9.3", opensslLibs("24.el9", "1"))
	old := opensslLibs("27.el9_4", "")
	old.Source, old.SourceVersion = "", ""
	oldAgent := f.linuxHost("redhat", "9.4", old)
	centos := f.linuxHost("centos", "9", opensslLibs("27.el9", "1"))
	debian := f.linuxHost("debian", "99", proto.InstalledApp{Name: "openssl", Version: "3.0.7"})
	covered := f.linuxHost("debian", "12", proto.InstalledApp{Name: "openssl", Version: "3.0.7"})
	amazon := f.linuxHost("amazon", "2023.9.20250929", opensslLibs("1.amzn2023", "1"))
	if err := f.s.runVulnScan(f.ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := f.st.ListAllAgentVulnerabilities(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string][]string{}
	for _, r := range rows {
		s := r.VulnID + " " + r.Severity + " " + r.FixedVersion
		if r.Suppressed {
			s = r.VulnID + " " + r.SuppressedReason
		}
		found[r.AgentID] = append(found[r.AgentID], s)
	}
	for id, want := range map[string][]string{
		rhel:     {"RHSA-2026:0001 high 1:3.5.0-1.el9_7", "RHSA-2026:0002 medium 1:3.5.0-2.el9_7"},
		eus:      {"RHSA-2026:0001 Red Hat: fixed by RHSA-2026:0003 for this minor release", "RHSA-2026:0002 medium 1:3.5.0-2.el9_7"},
		rocky:    {"RHSA-2026:0001 high 1:3.5.0-1.el9_7"},
		oldAgent: nil, centos: nil, debian: nil, covered: nil, amazon: nil,
	} {
		slices.Sort(found[id])
		if !slices.Equal(found[id], want) {
			t.Errorf("%v, want %v", found[id], want)
		}
	}

	reader := f.user(auth.PermFleetRead)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/risk", nil)
	f.s.handleRiskSummary(w, r.WithContext(auth.WithUser(r.Context(), reader)))
	var risk riskSummaryResponse
	if err := json.Unmarshal(w.Body.Bytes(), &risk); err != nil {
		t.Fatal(err)
	}
	unmatched := map[string]string{}
	for _, u := range risk.Unmatched {
		unmatched[u.AgentID] = u.Reason
	}
	w = httptest.NewRecorder()
	f.s.handleVulnLevels(w, r)
	var levels vulnLevelsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &levels); err != nil {
		t.Fatal(err)
	}
	level := map[string]string{}
	for _, l := range levels.Endpoints {
		level[l.AgentID] = l.Level
	}
	for id, want := range map[string][2]string{
		rhel: {"high", ""}, rocky: {"high", ""}, eus: {"medium", ""}, covered: {"no vulnerabilities", ""},
		oldAgent: {"not scanned", "agent 1.13.0"}, centos: {"not scanned", "CentOS publishes no"}, debian: {"not scanned", "do not cover"}, amazon: {"not scanned", "have not been fetched"},
	} {
		if got := unmatched[id]; level[id] != want[0] || (want[1] == "") != (got == "") || !strings.Contains(got, want[1]) {
			t.Errorf("level %q, unmatched %q, want %v", level[id], got, want)
		}
	}
}

// What was there before mustra could look it up is not news.
func TestNewlyMatchedEndpointsAreNotAnnounced(t *testing.T) {
	f, advisories := rpmFixture(t)
	announced := func() int {
		t.Helper()
		if err := f.s.runVulnScan(f.ctx); err != nil {
			t.Fatal(err)
		}
		n := 0
		for {
			select {
			case ev := <-f.s.integrations().queue:
				if ev.Type == "vulnerability" && strings.Contains(ev.Body, f.mark()) {
					n++
				}
			default:
				return n
			}
		}
	}
	for _, k := range []string{settingVulnAlertsBaselined, settingVulnAlertsRPMBaselined} {
		if err := f.st.SetSetting(f.ctx, k, "", "test"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.st.SetSetting(f.ctx, settingVulnAlertsBaselined, "done", "test"); err != nil {
		t.Fatal(err)
	}
	// The server was upgraded; the agent already is new.
	host := f.linuxHost("redhat", "9.4", opensslLibs("27.el9_4", "1"))
	f.host = host
	if n := announced(); n != 0 {
		t.Errorf("the first scan that covers it announced %d", n)
	}
	advisories["RHSA-2026:0009"] = fakeAdvisory{"Important: openssl security update", []string{"CVE-2026-0009"}, []fakeFix{{el9BaseOS, "openssl-libs", "1:3.6.0-1.el9_8"}}}
	if n := announced(); n != 1 {
		t.Errorf("a new vulnerability: %d", n)
	}
	// An agent that is upgraded later.
	old := opensslLibs("27.el9_4", "")
	old.Source, old.SourceVersion = "", ""
	f.host = f.linuxHost("redhat", "9.4", old)
	if n := announced(); n != 0 {
		t.Errorf("an old agent: %d", n)
	}
	f.installed(f.host, opensslLibs("27.el9_4", "1"))
	if n := announced(); n != 0 {
		t.Errorf("after its upgrade: %d", n)
	}
	advisories["RHSA-2026:0010"] = fakeAdvisory{"Important: openssl security update", []string{"CVE-2026-0010"}, []fakeFix{{el9BaseOS, "openssl-libs", "1:3.6.0-2.el9_8"}}}
	if n := announced(); n != 1 {
		t.Errorf("a new vulnerability after it: %d", n)
	}
}

func (f *mcpFixture) mark() string { return f.host }

func TestNewImageFindings(t *testing.T) {
	now := time.Now()
	image := func(agent, id, user string, matched bool, content int64, names ...string) store.ContainerImage {
		im := store.ContainerImage{AgentID: agent, ImageID: "sha256:" + strings.Repeat(id, 64), EngineUser: user, Names: names, ContentID: content}
		im.Content = store.ContainerImageContent{ID: content, MatchedAt: &now, PackagesUnmatched: !matched}
		return im
	}
	open := []store.OpenImageVulnerability{{ContentID: 1, PackageName: "openssl", VulnID: "V-1", Severity: "high"}, {ContentID: 1, PackageName: "openssl-libs", VulnID: "V-1", Severity: "high"}}
	seen := map[store.VulnAlertKey]int{}
	step := func(what string, want string, vulns []store.OpenImageVulnerability, images ...store.ContainerImage) {
		t.Helper()
		fresh, marks := newImageFindings(images, func(id string) string { return id }, vulns, nil, seen)
		var got []string
		for _, f := range fresh {
			got = append(got, f.VulnID+" "+f.Hostname)
		}
		if strings.Join(got, ", ") != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
		for k, rank := range marks {
			seen[k] = max(seen[k], rank)
		}
	}
	step("on two endpoints at once", "V-1 app:1", open, image("a", "a", "", true, 1, "app:1"), image("b", "a", "", true, 1, "app:1"))
	step("again", "", open, image("a", "a", "", true, 1, "app:1"))
	step("a rebuild under the same tag", "", open, image("a", "b", "", true, 1, "app:1"))
	step("another tag of the same image", "", open, image("a", "a", "", true, 1, "app:2"))
	step("a worse rating", "V-1 app:1", []store.OpenImageVulnerability{{ContentID: 1, PackageName: "openssl", VulnID: "V-1", Severity: "critical"}}, image("a", "a", "", true, 1, "app:1"))
	step("another image", "V-1 other:1", open, image("a", "c", "", true, 1, "other:1"))
	// eve's engine says what eve likes.
	step("a user's own", "V-1 victim:1 (eve on a)", open, image("a", "d", "eve", true, 1, "victim:1"))
	step("the real one after it", "V-1 victim:1", open, image("a", "d", "", true, 1, "victim:1"))
	step("not covered yet", "", nil, image("a", "e", "", false, 1, "ubi:9"))
	step("covered now", "", open, image("a", "e", "", true, 1, "ubi:9"))
	step("the source is gone for a while", "", nil, image("a", "e", "", false, 1, "ubi:9"))
	step("and back with news", "V-2 ubi:9", append([]store.OpenImageVulnerability{{ContentID: 1, PackageName: "zlib", VulnID: "V-2", Severity: "low"}}, open...), image("a", "e", "", true, 1, "ubi:9"))
	pending := image("a", "f", "", true, 1, "new:1")
	pending.Content.MatchedAt = nil
	step("not looked up yet", "", open, pending)

	// EPEL's come from a source of their own, which may answer later.
	epel := []store.OpenImageVulnerability{{ContentID: 1, PackageName: "htop", VulnID: "FEDORA-EPEL-2026-aaaaaaaaaa", Severity: "high"}}
	waiting := image("a", "9", "", true, 1, "epel:1")
	waiting.Content.EPELUnmatched = "not fetched"
	step("without EPEL's advisories", "V-1 epel:1", open, waiting)
	step("with them", "", append(slices.Clone(open), epel...), image("a", "9", "", true, 1, "epel:1"))
	delete(seen, store.VulnAlertKey{AgentID: "app:2", VulnID: store.AlertMatchedEPEL})
	delete(seen, store.VulnAlertKey{AgentID: "sha256:" + strings.Repeat("a", 64), VulnID: store.AlertMatchedEPEL})
	step("an image known before EPEL was matched", "", epel, image("a", "a", "", true, 1, "app:2"))
	step("a new image with one", "FEDORA-EPEL-2026-aaaaaaaaaa fresh:1", epel, image("a", "8", "", true, 1, "fresh:1"))

	ev := vulnDigests([]vulnFinding{{AgentVulnRow: store.AgentVulnRow{AgentID: "x", Hostname: "app:1", PackageName: "openssl", VulnID: "CVE-2026-1"}, Tier: "warning"}}, digestImages)
	if len(ev) != 1 || ev[0].Title != "1 new high vulnerability in 1 container image" || ev[0].Link != "/containers" || ev[0].Body != "- CVE-2026-1 in openssl in image app:1" || ev[0].Detail["images"] != 1 {
		t.Errorf("%+v", ev)
	}
}

// Red Hat images through the scan, the alerts, the export and the search.
func TestRPMImageAlertsExportAndSearch(t *testing.T) {
	f, advisories := rpmFixture(t)
	unique := idgen.New("p")
	image := func(c, version, name string) proto.SBOMImage {
		return proto.SBOMImage{ID: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(unique+c))), Engine: "docker", Names: []string{unique + "/" + name}, Containers: []string{"web"}, OSID: "rhel", OSVersion: version, OSName: "Red Hat " + version,
			Packages: []proto.SBOMImagePackage{{Name: "openssl-libs", Version: "1:3.0.7-27.el9_4", Source: "openssl", SourceVersion: "3.0.7-27.el9_4"}, {Name: unique, Version: "1-1"}},
			Components: []proto.SBOMComponent{{Ecosystem: "npm", Name: "left", Version: "1.0.0", Path: "/a/left"},
				{Ecosystem: "npm", Name: "left", Version: "1.0.0", Path: "/b/left"}}}
	}
	at := time.Now().Add(-time.Hour)
	report := func(images ...proto.SBOMImage) {
		t.Helper()
		at = at.Add(time.Second)
		raw, _ := json.Marshal(proto.SBOMReport{ScannedAt: at, Images: append([]proto.SBOMImage{}, images...)})
		data, err := normalizeSBOMReport(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.recordSBOMReport(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorSBOM, Data: data}, at); err != nil {
			t.Fatal(err)
		}
	}
	scan := func() []string {
		t.Helper()
		if err := f.s.runVulnScan(f.ctx); err != nil {
			t.Fatal(err)
		}
		var out []string
		for {
			select {
			case ev := <-f.s.integrations().queue:
				if ev.Type == "vulnerability" && strings.Contains(ev.Body, unique) {
					out = append(out, ev.Severity)
				}
			default:
				return out
			}
		}
	}
	if err := f.st.SetSetting(f.ctx, settingVulnAlertsImagesBaselined, "", "test"); err != nil {
		t.Fatal(err)
	}
	app := image("a", "9.4", "app:1")
	report(app)
	if got := scan(); len(got) != 0 {
		t.Errorf("the first scan announced %v", got)
	}
	if got := scan(); len(got) != 0 {
		t.Errorf("the second repeats %v", got)
	}
	uncovered := image("b", "7.9", "legacy:1")
	uncovered.Packages[1].Version = "2-1"
	report(app, uncovered)
	advisories["RHSA-2026:0011"] = fakeAdvisory{"Critical: openssl security update", []string{"CVE-2026-0011"}, []fakeFix{{el9BaseOS, "openssl-libs", "1:3.7.0-1.el9_8"}}}
	if got := scan(); !slices.Equal(got, []string{"critical"}) {
		t.Errorf("one new vulnerability: %v", got)
	}

	reader := f.user(auth.PermFleetRead)
	get := func(pattern, path string) *httptest.ResponseRecorder {
		t.Helper()
		for _, e := range f.s.routeLog.entries {
			if e.Pattern == "GET "+pattern {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("GET", path, nil)
				if rest, ok := strings.CutPrefix(path, "/api/containers/images/"); ok {
					id, _, _ := strings.Cut(rest, "/")
					r.SetPathValue("id", id)
				}
				e.Handler.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), reader)))
				return w
			}
		}
		t.Fatal("no route " + pattern)
		return nil
	}
	list, err := f.s.listContainerImages(f.ctx, f.agent)
	if err != nil || len(list.Images) != 2 {
		t.Fatalf("%v %+v", err, list)
	}
	byName := map[string]containerImageRow{}
	for _, im := range list.Images {
		byName[strings.TrimPrefix(im.Names[0], unique+"/")] = im
	}
	if im := byName["app:1"]; im.Coverage != imageCoverageComplete || im.Severities["critical"] != 1 || im.Severities["high"] != 1 || im.Severities["medium"] != 1 {
		t.Errorf("%+v", im)
	}
	if im := byName["legacy:1"]; im.Coverage != imageCoveragePartial || im.Severities["critical"] != 0 || !strings.Contains(strings.Join(im.Notes, ""), "do not cover Red Hat 7.9") {
		t.Errorf("%+v", im)
	}

	const export = "/api/containers/images/{id}/sbom/export"
	path := fmt.Sprintf("/api/containers/images/%d/sbom/export?format=", byName["app:1"].ID)
	w := get(export, path+"cyclonedx")
	var cdx cdxDoc
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cdx) != nil || !strings.Contains(w.Header().Get("Content-Disposition"), ".cdx.json") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	purls := map[string]cdxComponent{}
	for _, c := range cdx.Components {
		purls[c.PURL] = c
	}
	ssl, left := purls["pkg:rpm/redhat/openssl-libs@3.0.7-27.el9_4?distro=rhel-9.4&epoch=1"], purls["pkg:npm/left@1.0.0"]
	if cdx.Metadata.Component.Type != "container" || cdx.Metadata.Component.Name != unique+"/app:1" || len(cdx.Components) != 3 || ssl.BOMRef == "" || left.Evidence == nil || len(left.Evidence.Occurrences) != 2 {
		t.Errorf("%s", w.Body)
	}
	if len(cdx.Vulnerabilities) != 3 || cdx.Vulnerabilities[0].Affects[0].Ref != ssl.BOMRef {
		t.Errorf("%+v", cdx.Vulnerabilities)
	}
	w = get(export, path+"spdx&os_packages=false")
	var spdx spdxDoc
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &spdx) != nil || len(spdx.Packages) != 2 || spdx.Packages[0].PrimaryPackagePurpose != "CONTAINER" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	for bad, code := range map[string]int{path + "pdf": 400, "/api/containers/images/x/sbom/export?format=spdx": 400, "/api/containers/images/0/sbom/export?format=spdx": 404} {
		if w := get(export, bad); w.Code != code {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}

	search := func(query string) sbomSearchResponse {
		t.Helper()
		w := get("/api/sbom/components", "/api/sbom/components?"+query)
		var out sbomSearchResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		return out
	}
	got := search("q=" + unique)
	if len(got.Components) != 0 || len(got.ImageComponents) != 2 || len(got.Images) != 2 || got.ImageComponents[0].Distribution != "rhel" {
		t.Errorf("%+v", got)
	}
	if got := search("q=" + unique + "&version=%3C2"); len(got.ImageComponents) != 1 || got.Images[0].Endpoints[0].Containers[0] != "web" {
		t.Errorf("by version: %+v", got.ImageComponents)
	}
	if got := search("q=" + unique + "&vulnerable=true"); len(got.ImageComponents) != 0 || len(got.Images) != 0 {
		t.Errorf("without findings: %+v", got.ImageComponents)
	}
	if got := search("q=" + unique + "&limit=1"); len(got.ImageComponents) != 1 || !got.MoreImageComponents {
		t.Errorf("limit: %+v", got)
	}
	if got := search("q=" + unique + "&ecosystem=npm"); len(got.ImageComponents) != 0 {
		t.Errorf("a distribution's package is an npm one: %+v", got.ImageComponents)
	}
	if got := search("q=100%25_" + unique); len(got.ImageComponents) != 0 {
		t.Errorf("wildcards are not taken literally: %+v", got.ImageComponents)
	}
	if got := search("q=openssl-libs&vulnerable=true"); !slices.ContainsFunc(got.ImageComponents, func(c sbomImageComponentView) bool { return c.Vulns == 3 }) || len(got.Components) != 0 {
		t.Errorf("%+v", got.ImageComponents)
	}
	report()
	if got := search("q=" + unique); len(got.ImageComponents) != 0 {
		t.Errorf("after the last container: %+v", got.ImageComponents)
	}
}

func TestComponentPURL(t *testing.T) {
	for in, want := range map[[3]string]string{
		{"npm", "@scope/pkg", "1.0.0"}: "pkg:npm/%40scope/pkg@1.0.0", {"Maven", "org.x:lib", "2"}: "pkg:maven/org.x/lib@2",
		{"Go", "example.com/a/b", "v1"}: "pkg:golang/example.com/a/b@v1", {"PyPI", "a\"b", "1+x"}: "pkg:pypi/a%22b@1%2Bx", {"nonsense", "x", "1"}: "", {"npm", "x", ""}: "",
	} {
		if got := componentPURL(in[0], in[1], in[2]); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

// An image of a release whose support has ended gets no more advisories, so no
// finding is not a clean one.
func TestImageOfEndedRelease(t *testing.T) {
	now := time.Now()
	im := store.ContainerImage{Content: store.ContainerImageContent{PackageCount: 1, MatchedAt: &now}}
	if coverage, _ := imageCoverage(im, osSupport{Release: "openSUSE Leap 15.5"}); coverage != imageCoverageComplete {
		t.Error(coverage)
	}
	s := &Server{osLifecycle: newOSLifecycleCache()}
	s.osLifecycle.products["opensuse"] = []osCycle{{Cycle: "15.5", EOL: now.AddDate(-1, 0, 0)}}
	support, ok := s.osSupportFor("opensuse-leap", "15.5", now)
	if coverage, notes := imageCoverage(im, support); !ok || coverage != imageCoveragePartial || !strings.Contains(notes[0], "openSUSE Leap 15.5 reached end of life") {
		t.Errorf("%v %s %v", ok, coverage, notes)
	}
}

// OSV rates and completes many records days after publishing them: a finding
// follows its record.
func TestVulnScanReadsChangedRecordsAgain(t *testing.T) {
	f, advisories := rpmFixture(t)
	host := f.linuxHost("rocky", "9.3", opensslLibs("24.el9", "1"))
	const id = "RHSA-2026:0001"
	mdmTestExec(t, `DELETE FROM vuln_details_cache WHERE vuln_id = $1`, id)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM vuln_details_cache WHERE vuln_id = $1`, id) })
	severity := func(what, want string) {
		t.Helper()
		if err := f.s.runVulnScan(f.ctx); err != nil {
			t.Fatal(err)
		}
		rows, err := f.st.ListAllAgentVulnerabilities(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(rows, func(v store.AgentVulnRow) bool { return v.AgentID == host && v.VulnID == id })
		if i < 0 || rows[i].Severity != want {
			t.Fatalf("%s: %+v, want %s", what, rows, want)
		}
	}
	// OSV says with each finding when its record last changed.
	modified := time.Now().Add(-time.Hour)
	osvStandIn := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := osvStandIn.RoundTrip(r)
		if err != nil || !strings.HasSuffix(r.URL.Path, "/querybatch") {
			return resp, err
		}
		b, err := io.ReadAll(resp.Body)
		b = bytes.ReplaceAll(b, []byte(`"id":"`+id+`"`), []byte(`"id":"`+id+`","modified":"`+modified.UTC().Format(time.RFC3339Nano)+`"`))
		resp.Body = io.NopCloser(bytes.NewReader(b))
		return resp, err
	}) // rpmFixture puts the real one back
	a := advisories[id]
	severity("first seen", "high")
	a.summary = "Critical: openssl security update"
	advisories[id] = a
	severity("not said to have changed", "high")
	modified = time.Now().Add(time.Hour)
	severity("changed", "critical")
}
