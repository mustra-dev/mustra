package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/store"
)

func testImageID(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func TestNormalizeSBOMImages(t *testing.T) {
	if normalizeSBOMImages(nil) != nil {
		t.Error("images that were not reported became none")
	}
	if got := normalizeSBOMImages([]proto.SBOMImage{}); got == nil || len(got) != 0 {
		t.Error("no images became not reported")
	}
	many := make([]proto.SBOMImagePackage, maxImagePackages+5)
	for i := range many {
		many[i] = proto.SBOMImagePackage{Name: fmt.Sprint("p", i), Version: "1"}
	}
	got := normalizeSBOMImages([]proto.SBOMImage{
		{ID: testImageID("a"), OSID: "debian\x00", Names: []string{"app:1\x1b[2J", "app:1\x1b[2J", ""}, ReadAt: time.Now().Add(48 * time.Hour),
			Packages: []proto.SBOMImagePackage{{Name: "a\x00b", Version: "1"}, {Name: "x"}, {Version: "1"}},
			Components: []proto.SBOMComponent{{Ecosystem: "npm", Name: "l\x00", Version: "1", Kind: "evil"}, {Ecosystem: "nonsense", Name: "x", Version: "1"},
				{Ecosystem: "npm", Name: "\x01", Version: "1"}}},
		{ID: testImageID("a")}, // the same again
		{ID: "sha256:short"}, {ID: "../../x"},
		{ID: testImageID("b"), Packages: many},
	})
	if len(got) != 2 {
		t.Fatalf("%d images", len(got))
	}
	a, b := got[0], got[1]
	if a.OSID != "debian" || !slices.Equal(a.Names, []string{"app:1[2J"}) || a.ReadAt.After(time.Now().Add(time.Hour)) ||
		len(a.Packages) != 1 || a.Packages[0].Name != "ab" || len(a.Components) != 1 || a.Components[0].Name != "l" || a.Components[0].Kind != "library" || a.Incomplete != "" {
		t.Errorf("%+v", a)
	}
	if len(b.Packages) != maxImagePackages || b.Incomplete == "" {
		t.Errorf("an image cut short is not said to be: %d %q", len(b.Packages), b.Incomplete)
	}
	lots := make([]proto.SBOMImage, maxReportImages+10)
	for i := range lots {
		lots[i].ID = fmt.Sprintf("sha256:%064x", i)
	}
	if got := normalizeSBOMImages(lots); len(got) != maxReportImages {
		t.Errorf("kept %d images", len(got))
	}
}

func TestDistroSourceRelease(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"debian", "12"}: "Debian:12", {"debian", "11.5"}: "Debian:11", {"debian", ""}: "", {"debian", "sid"}: "",
		{"ubuntu", "24.04"}: "Ubuntu:24.04", {"ubuntu", "24"}: "", {"ubuntu", "24.04:Pro"}: "",
		{"alpine", "3.20.3"}: "Alpine:v3.20", {"alpine", "3.21_alpha20240807"}: "", {"alpine", "edge"}: "",
		{"rhel", "9.4"}: "Red Hat:enterprise_linux:9", {"redhat", "10.1"}: "Red Hat:enterprise_linux:10", {"rhel", "6.10"}: "", {"rhel", ""}: "", {"rhel", "9.4-beta"}: "",
		{"rocky", "9.3"}: "Rocky Linux:9", {"almalinux", "8.9"}: "AlmaLinux:8", {"almalinux", "x"}: "",
		{"opensuse-leap", "15.6"}: "openSUSE:Leap 15.6", {"opensuse-leap", "16.0"}: "openSUSE:Leap 16.0", {"opensuse-tumbleweed", "20261228"}: "openSUSE:Tumbleweed",
		{"sles", "15.6"}: "SUSE:Linux Enterprise Module for Basesystem 15 SP6", {"sles", "12.5"}: "SUSE:Linux Enterprise Server 12 SP5",
		{"sles", "16.0"}: "SUSE:Linux Enterprise Server 16.0", {"sl-micro", "6.1"}: "SUSE:Linux Micro 6.1", {"sles", "15-SP6"}: "",
		{"amzn", "2023"}: "Amazon Linux:2023", {"amazon", "2023.12.20261219"}: "Amazon Linux:2023", {"amzn", "2"}: "", {"amzn", "20231"}: "",
		{"wolfi", "20230201"}: "Wolfi", {"chainguard", "20230214"}: "Chainguard", {"centos", "9"}: "", {"fedora", "44"}: "Fedora:44", {"fedora", "rawhide"}: "", {"ol", "9.9"}: "Oracle Linux:9:x86_64", {"oracle", "7.9"}: "", {"centos", "10"}: "", {"", ""}: "",
	} {
		if got := distroSourceOf(in[0], in[1], "").release; got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

// fakeVulnSources stands in for OSV and Debian's tracker: vulns by
// "ecosystem|name|version", and the releases OSV has advisories for.
func fakeVulnSources(t *testing.T, vulns map[string][]string, releases ...string) {
	t.Helper()
	answer := func(r *http.Request) any {
		switch {
		case r.URL.Host == "security-tracker.debian.org":
			return map[string]any{"openssl": map[string]any{"CVE-2026-0002": map[string]any{"releases": map[string]any{
				"bookworm": map[string]string{"status": "open", "nodsa": "Minor issue", "nodsa_reason": ""}}}}}
		case strings.HasSuffix(r.URL.Path, "/querybatch"):
			var req struct {
				Queries []struct {
					Version string
					Package struct{ Name, Ecosystem string }
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := []any{}
			for _, q := range req.Queries {
				ids := vulns[q.Package.Ecosystem+"|"+q.Package.Name+"|"+q.Version]
				if q.Package.Name == "curl" && strings.HasPrefix(q.Version, "0") && slices.Contains(releases, q.Package.Ecosystem) {
					ids = []string{"P-1", "P-2", "P-3", "P-4", "P-5", "P-6"}
				}
				found := []map[string]string{}
				for _, id := range ids {
					found = append(found, map[string]string{"id": id})
				}
				results = append(results, map[string]any{"vulns": found})
			}
			return map[string]any{"results": results}
		}
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if strings.HasPrefix(id, "P-") {
			t.Errorf("a probe's finding %s was looked up", id)
		}
		return map[string]any{"id": id, "summary": "About " + id, "database_specific": map[string]string{"severity": "HIGH"},
			"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "npm", "name": "left"},
				"ranges": []any{map[string]any{"type": "SEMVER", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "1.0.9"}}}}}}}
	}
	old := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		_ = json.NewEncoder(w).Encode(answer(r))
		return w.Result(), nil
	})
	t.Cleanup(func() { http.DefaultTransport = old })
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Images from the report to the API: matched by their own release, shown per
// image with who runs it, and never the endpoint's own findings.
func TestImageArchitecture(t *testing.T) {
	for in, want := range map[string]string{"arm64": "Oracle Linux:9:aarch64", "amd64": "Oracle Linux:9:x86_64", "": "Oracle Linux:9:x86_64"} {
		if got := lookupImage(store.ContainerImageContent{OSID: "ol", OSVersion: "9.6", Architecture: in}).source.release; got != want {
			t.Errorf("%q is looked up as %q", in, got)
		}
	}
	for _, x := range []struct {
		image, host string
		want        bool
	}{{"amd64", "arm64", true}, {"arm64", "amd64", true}, {"386", "amd64", false}, {"arm", "arm64", false}, {"", "arm64", false}, {"riscv64", "amd64", false}} {
		if got := emulated(x.image, x.host); got != x.want {
			t.Errorf("%s on %s: %v", x.image, x.host, got)
		}
	}
}

func TestContainerImages(t *testing.T) {
	f := newMCPFixture(t)
	f.s.debsec = debsec.NewIndex()
	fakeVulnSources(t, map[string][]string{
		"Debian:12|openssl|3.0.11": {"DEBIAN-CVE-2026-0001", "DEBIAN-CVE-2026-0002"},
		"npm|left|1.0.0":           {"GHSA-left"},
		"Debian:99|openssl|3.0.11": {"DEBIAN-CVE-2026-0009"},
	}, "Debian:12", "Alpine:v3.20")
	if err := f.s.debsec.Refresh(f.ctx, nil); err != nil {
		t.Fatal(err)
	}
	second := idgen.New("agt-")
	if err := f.st.UpsertOnRegister(f.ctx, second, proto.AgentInfo{Hostname: "second", OS: "linux", Arch: "arm64"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteAgent(f.ctx, second) })

	at := time.Now().Add(-time.Hour)
	report := func(agent string, images []proto.SBOMImage) {
		t.Helper()
		at = at.Add(time.Second)
		raw, _ := json.Marshal(proto.SBOMReport{ScannedAt: at, Images: images})
		data, err := normalizeSBOMReport(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.recordSBOMReport(f.ctx, proto.SensorSnapshot{AgentID: agent, Sensor: proto.SensorSBOM, Data: data}, at); err != nil {
			t.Fatal(err)
		}
	}
	unique := idgen.New("p") // contents no other test run stored
	ssl := []proto.SBOMImagePackage{{Name: "libssl3", Version: "3.0.11", Source: "openssl", SourceVersion: "3.0.11"},
		{Name: "openssl", Version: "3.0.11"}, {Name: unique, Version: "1"}}
	debian := proto.SBOMImage{ID: testImageID("a"), Engine: "docker", Names: []string{"app:1"}, Containers: []string{"web"}, OSID: "debian", OSVersion: "12",
		OSName: "Debian GNU/Linux 12", Architecture: "amd64", ReadAt: at, Packages: ssl, Components: []proto.SBOMComponent{{Ecosystem: "npm", Name: "left", Version: "1.0.0", Path: "/app/left"}}}
	alpine := proto.SBOMImage{ID: testImageID("b"), Engine: "docker", OSID: "alpine", OSVersion: "3.20.1", Packages: []proto.SBOMImagePackage{{Name: "musl", Version: "1"}, {Name: unique, Version: "1"}}}
	unknown := proto.SBOMImage{ID: testImageID("c"), Engine: "docker", OSID: "debian", OSVersion: "99", OSName: "Debian 99", Packages: ssl}
	cut := alpine
	cut.ID, cut.Incomplete = testImageID("d"), "the engine stopped answering"
	empty := proto.SBOMImage{ID: testImageID("e"), Engine: "docker"}
	report(f.agent, []proto.SBOMImage{debian, alpine, unknown, cut, empty})
	debian.Containers, debian.Names = []string{"web-2"}, []string{"registry.example.com/app:1"}
	// A user's own engine reports the same image ID with nothing in it.
	forged := proto.SBOMImage{ID: testImageID("a"), Engine: "podman", EngineUser: "eve", OSID: "debian", OSVersion: "12", Packages: []proto.SBOMImagePackage{{Name: "clean", Version: "1"}}}
	report(second, []proto.SBOMImage{debian, forged})

	list := func(agent string) map[string]containerImageRow {
		t.Helper()
		resp, err := f.s.listContainerImages(f.ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]containerImageRow{}
		for _, im := range resp.Images {
			mine := slices.ContainsFunc(im.Endpoints, func(e containerImageEndpoint) bool { return e.AgentID == f.agent || e.AgentID == second })
			if mine {
				out[im.ImageID[7:8]+im.EngineUser] = im
			}
		}
		return out
	}
	if got := list(""); got["a"].Coverage != imageCoveragePending || got["e"].Coverage != imageCoveragePartial {
		t.Errorf("before the first scan: %+v", got)
	}
	if err := f.s.runVulnScan(f.ctx); err != nil {
		t.Fatal(err)
	}
	got := list("")
	if len(got) != 6 {
		t.Fatalf("%d images: %+v", len(got), got)
	}
	a := got["a"]
	if a.Coverage != imageCoverageComplete || a.Severities["high"] != 2 || a.Suppressed != 1 || len(a.Endpoints) != 2 || len(a.Names) != 2 || a.Packages != 3 || a.Components != 1 {
		t.Errorf("the Debian image: %+v", a)
	}
	if b := got["b"]; b.Coverage != imageCoverageComplete || b.Severities["high"] != 0 {
		t.Errorf("the Alpine image: %+v", b)
	}
	if c := got["c"]; c.Coverage != imageCoveragePartial || c.Severities["high"] != 0 || !strings.Contains(strings.Join(c.Notes, ""), "do not cover Debian 99") {
		t.Errorf("a release the source does not cover reads as looked up: %+v", c)
	}
	for _, k := range []string{"d", "e"} {
		if got[k].Coverage != imageCoveragePartial || len(got[k].Notes) == 0 {
			t.Errorf("image %s reads as clean: %+v", k, got[k])
		}
	}
	if eve := got["aeve"]; len(eve.Endpoints) != 1 || eve.Severities["high"] != 0 {
		t.Errorf("a user's own image is mixed with the host's: %+v", eve)
	}
	for _, e := range a.Endpoints {
		if a.Architecture != "amd64" || e.Emulated != (e.AgentID == second) {
			t.Errorf("built for %q, on %s emulated %v", a.Architecture, e.Hostname, e.Emulated)
		}
	}
	if one := list(second); len(one) != 2 || len(one["a"].Endpoints) != 1 {
		t.Errorf("one endpoint's: %+v", one)
	}

	// Nothing of it is the endpoint's own.
	vulns, err := f.st.ListAllAgentVulnerabilities(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vulns {
		if v.AgentID == f.agent || v.AgentID == second {
			t.Errorf("an image's finding is the endpoint's: %+v", v)
		}
	}
	if comps, err := f.st.ListAgentSBOM(f.ctx, f.agent); err != nil || len(comps) != 0 {
		t.Errorf("an image's components are the endpoint's: %v %v", comps, err)
	}

	get := func(u *store.User, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		for _, e := range f.s.routeLog.entries {
			if e.Pattern == "GET /api/containers/images" && !strings.Contains(path, "images/") || e.Pattern == "GET /api/containers/images/{id}" && strings.Contains(path, "images/") {
				r.SetPathValue("id", path[strings.LastIndex(path, "/")+1:])
				e.Handler.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), u)))
				return w
			}
		}
		t.Fatal("no route for " + path)
		return nil
	}
	reader := f.user(auth.PermFleetRead)
	w := get(reader, fmt.Sprint("/api/containers/images/", a.ID))
	var d containerImageDetail
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// libssl3 and openssl each have both advisories; left has one.
	if len(d.Vulnerabilities) != 5 || len(d.Packages) != 3 || len(d.Components) != 1 {
		t.Errorf("%+v", d)
	}
	for _, v := range d.Vulnerabilities {
		if want := v.VulnID == "DEBIAN-CVE-2026-0002"; v.Suppressed != want || (v.SuppressedReason != "") != want {
			t.Errorf("%+v", v)
		}
		if v.Package == "left" && v.FixedVersion != "1.0.9" {
			t.Errorf("no fixed version: %+v", v)
		}
	}
	if last := d.Vulnerabilities[len(d.Vulnerabilities)-1]; !last.Suppressed {
		t.Error("set-aside findings are not last")
	}
	if w := get(reader, "/api/containers/images"); w.Code != 200 || !strings.Contains(w.Body.String(), `"reporting"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	for path, code := range map[string]int{"/api/containers/images/0": 404, "/api/containers/images/x": 400} {
		if w := get(reader, path); w.Code != code {
			t.Errorf("%s: %d", path, w.Code)
		}
	}

	// A report that could not list images keeps them; an empty one does not.
	report(second, nil)
	if got := list(second); len(got) != 2 {
		t.Errorf("after a report without images: %+v", got)
	}
	report(second, []proto.SBOMImage{})
	if got := list(second); len(got) != 0 {
		t.Errorf("after the last container: %+v", got)
	}
	report(f.agent, []proto.SBOMImage{})
	if _, err := f.st.PruneSBOMComponents(f.ctx); err != nil {
		t.Fatal(err)
	}
	if left, err := f.st.ListImageContents(f.ctx, []int64{a.contentID}); err != nil || len(left) != 0 {
		t.Errorf("contents no endpoint has any more: %v %v", left, err)
	}
	if v, err := f.st.ListImageVulnerabilities(f.ctx, a.contentID); err != nil || len(v) != 0 {
		t.Errorf("their findings: %v %v", v, err)
	}
}

// An agent before 1.12.0 sends no images, and a server before 1.17 ignores
// them: neither may read as "no containers".
func TestSBOMReportWithoutImagesStaysUnknown(t *testing.T) {
	out, err := normalizeSBOMReport([]byte(`{"components":[]}`))
	if err != nil || strings.Contains(string(out), "images") {
		t.Errorf("%s %v", out, err)
	}
	if out, _ = normalizeSBOMReport([]byte(`{"components":[],"images":[]}`)); !strings.Contains(string(out), `"images":[]`) {
		t.Errorf("%s", out)
	}
}
