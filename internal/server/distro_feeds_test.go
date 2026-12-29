package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/rpmadv"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestOtherVendorsAndEPEL(t *testing.T) {
	app := func(name, vendor string) proto.InstalledApp {
		return proto.InstalledApp{Name: name, Version: "1.0-1.el9", Source: name, SourceVersion: "1.0-1.el9", Publisher: vendor}
	}
	apps := []proto.InstalledApp{app("bash", "Rocky Enterprise Software Foundation"), app("htop", "Fedora Project"), app("containerd.io", "Docker"), app("docker-ce", "Docker"),
		app("docker-ce-cli", "Docker"), app("docker-compose-plugin", "Docker"), app("code", "Microsoft"), app("a", "V1\x00"), app("b", "V2"), app("mysql", "Oracle and/or its affiliates")}
	rocky := distroSourceOf("rocky", "9.7", "amd64")
	packages, _, others := distroPackages(rocky, apps)
	if len(packages) != 2 || packages[1].name != "htop" || !slices.Equal(packages[1].keys(rocky), []pkgKey{{"EPEL:9", "htop", "1.0-1.el9"}}) {
		t.Errorf("%+v", packages)
	}
	if want := "8 installed packages are not matched, because no source covers the vendor: Docker (containerd.io, docker-ce, docker-ce-cli and 1 more), Microsoft (code), Oracle and/or its affiliates (mysql), 2 more."; others != want {
		t.Errorf("%q", others)
	}
	if epelUnmatched(packages, map[string]bool{"EPEL:9": true}) != "" || epelUnmatched(packages, nil) == "" {
		t.Error("EPEL's packages without advisories")
	}
	for in, want := range map[[2]string]string{{"rocky", "10.3"}: "EPEL:10.3", {"centos", "10"}: "EPEL:10", {"redhat", "8.10"}: "EPEL:8", {"oracle", "9.9"}: "EPEL:9", {"fedora", "44"}: "", {"amazon", "2023"}: ""} {
		if got := distroSourceOf(in[0], in[1], "arm64").epel; got != want {
			t.Errorf("%v: %q", in, got)
		}
	}
	// CentOS has no advisories, its packages from EPEL do.
	stream := distroSourceOf("centos", "9", "amd64")
	if packages, _, others := distroPackages(stream, []proto.InstalledApp{app("bash", "CentOS"), app("htop", "Fedora Project")}); len(packages) != 1 || packages[0].name != "htop" || others != "" {
		t.Errorf("%+v %q", packages, others)
	}
	// Oracle's rebuild of EPEL has Oracle's name on it.
	oracle := distroSourceOf("oracle", "9.9", "arm64")
	packages, _, others = distroPackages(oracle, []proto.InstalledApp{app("oracle-epel-release-el9", "Oracle America"), app("htop", "Oracle America"), app("mysql", "Oracle and/or its affiliates")})
	if want := []pkgKey{{"EPEL:9/Oracle Linux:9:aarch64", "htop", "1.0-1.el9"}, {"Oracle Linux:9:aarch64", "htop", "1.0-1.el9"}}; len(packages) != 2 || !slices.Equal(packages[1].keys(oracle), want) || !strings.Contains(others, "(mysql)") {
		t.Errorf("%+v %q", packages, others)
	}
	for name, source := range map[string]string{"kernel-uek-modules": "kernel-uek", "kernel-headers": "kernel-headers", "perf": "kernel-tools"} {
		if !rpmKernelBuildOnly(name, source) {
			t.Errorf("%s from %s is looked up as a kernel", name, source)
		}
	}
	if rpmKernelBuildOnly("kernel-uek-core", "kernel-uek") {
		t.Error("Oracle's kernel is left out")
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeFeeds answers for Oracle's and Fedora's advisories, after fakeOSV. The
// returned map holds what each URL prefix serves, and can be changed.
func fakeFeeds(t *testing.T, f *mcpFixture) map[string]string {
	t.Helper()
	next := http.DefaultTransport
	serve := map[string]string{}
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		u := r.URL.String()
		if !strings.HasPrefix(u, "https://yum.oracle.com/") && !strings.HasPrefix(u, "https://bodhi.fedoraproject.org/") {
			return next.RoundTrip(r)
		}
		best := ""
		for prefix := range serve {
			if strings.HasPrefix(u, prefix) && len(prefix) > len(best) {
				best = prefix
			}
		}
		resp := &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(serve[best]))}
		if best == "" {
			resp.StatusCode, resp.Status = 503, "503 busy"
		}
		return resp, nil
	})
	clean := func() {
		for _, name := range []string{"Oracle Linux:9:x86_64", "Fedora:44", "EPEL:9"} {
			_ = f.st.SaveAdvisoryFeed(f.ctx, name, []byte{}, time.Time{})
		}
	}
	clean()
	t.Cleanup(func() { http.DefaultTransport = next; clean() })
	f.s.rpmAdvisories = rpmadv.Index{Store: f.st}
	return serve
}

func bodhiList(release string, updates ...[3]string) string {
	var list []string
	for _, u := range updates {
		list = append(list, fmt.Sprintf(`{"updateid":%q,"type":"security","status":"stable","severity":"high","date_pushed":"2026-12-20 00:00:00","release":{"name":%q},"bugs":[{"title":%q}],"builds":[{"nvr":%q,"type":"rpm","epoch":0}]}`, u[0], release, u[1], u[2]))
	}
	return fmt.Sprintf(`{"pages":1,"total":%d,"updates":[%s]}`, len(updates), strings.Join(list, ","))
}

func oracleRepository(serve map[string]string, base, content string) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(content))
	_ = zw.Close()
	sum := sha256.Sum256(b.Bytes())
	serve[base+"repodata/repomd.xml"] = `<repomd><data type="updateinfo"><checksum type="sha256">` + hex.EncodeToString(sum[:]) + `</checksum><location href="repodata/u.gz"/></data></repomd>`
	serve[base+"repodata/u.gz"] = b.String()
}

const bodhiEPEL9 = "https://bodhi.fedoraproject.org/updates/?page=1&releases=EPEL-9&"

func TestVulnScanWithDistributionFeeds(t *testing.T) {
	f, _ := rpmFixture(t)
	serve := fakeFeeds(t, f)
	const ol9 = "https://yum.oracle.com/repo/OracleLinux/OL9/"
	for _, repo := range []string{"baseos/latest", "appstream", "codeready/builder", "addons", "UEKR7", "UEKR8"} {
		oracleRepository(serve, ol9+repo+"/x86_64/", "<updates/>")
	}
	oracleRepository(serve, ol9+"appstream/x86_64/", `<updates><update type="security"><id>ELSA-2026-0003</id><title>nodejs security update</title><severity>Important</severity>
<references><reference id="CVE-2026-0003" type="cve"/></references><pkglist>
<collection><module name="nodejs" stream="20"/><package name="nodejs" epoch="1" version="20.9" release="1.module+el9+1" arch="x86_64"/></collection>
<collection><module name="nodejs" stream="22"/><package name="nodejs" epoch="1" version="22.2" release="1.module+el9+1" arch="x86_64"/></collection></pkglist></update></updates>`)
	serve["https://bodhi.fedoraproject.org/updates/?page=1&releases=F44&"] = bodhiList("F44", [3]string{"FEDORA-2026-aaaaaaaaaa", "CVE-2026-0044", "chromium-150.0-1.fc44"})

	node := func(version, stream string) proto.InstalledApp {
		return proto.InstalledApp{Name: "nodejs", Version: version, Epoch: "1", Source: "nodejs", SourceVersion: version, Module: "nodejs:" + stream, Publisher: "Oracle America"}
	}
	htop := proto.InstalledApp{Name: "htop", Version: "3.0-1.el9", Source: "htop", SourceVersion: "3.0-1.el9", Publisher: "Fedora Project"}
	docker := proto.InstalledApp{Name: "docker-ce", Version: "27-1", Source: "docker-ce", SourceVersion: "27-1", Publisher: "Docker"}
	oracle := f.linuxHost("oracle", "9.9", node("20.1-1.module+el9+1", "20"))
	other := f.linuxHost("oracle", "9.9", node("18.1-1.module+el9+1", "18"), docker)
	fedora := f.linuxHost("fedora", "44", proto.InstalledApp{Name: "chromium-common", Version: "149.0-1.fc44", Source: "chromium", SourceVersion: "149.0-1.fc44", Publisher: "Fedora Project"})
	rocky := f.linuxHost("rocky", "9.3", opensslLibs("99.el9", "9"), htop)
	stream := f.linuxHost("centos", "9", opensslLibs("1.el9", "1"), htop)
	old := f.linuxHost("fedora", "45", proto.InstalledApp{Name: "chromium", Version: "149.0-1.fc45"})
	hosts := map[string]string{old: "old", oracle: "oracle", other: "other", fedora: "fedora", rocky: "rocky", stream: "stream"}

	scan := func() (map[string]string, map[string]store.VulnScanStatus) {
		t.Helper()
		if err := f.s.runVulnScan(f.ctx); err != nil {
			t.Fatal(err)
		}
		rows, err := f.st.ListAllAgentVulnerabilities(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]string{}
		for _, r := range rows {
			if name := hosts[r.AgentID]; name != "" {
				found[name] += r.PackageName + " " + r.VulnID + " " + r.Severity + " " + r.FixedVersion + " " + strings.Join(r.CVEIDs, ",") + ";"
			}
		}
		all, err := f.st.ListVulnScanStatus(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		status := map[string]store.VulnScanStatus{}
		for id, name := range hosts {
			status[name] = all[id]
		}
		return found, status
	}

	// Fedora answers for 44 but not for EPEL.
	found, status := scan()
	if found["oracle"] != "nodejs ELSA-2026-0003 high 1:20.9-1.module+el9+1 CVE-2026-0003;" || found["other"] != "" {
		t.Errorf("Oracle's module streams: %v", found)
	}
	if found["fedora"] != "chromium-common FEDORA-2026-aaaaaaaaaa high 150.0-1.fc44 CVE-2026-0044;" || status["fedora"].NotLookedUp() != "" {
		t.Errorf("Fedora: %v %+v", found, status["fedora"])
	}
	if got := status["old"].Unmatched; !strings.Contains(got, "needs agent 1.13.0") || strings.Contains(got, "fetched") {
		t.Errorf("an old agent: %q", got)
	}
	now := time.Now()
	if level, reason := vulnLevel(status["rocky"], true, now); level != "not scanned" || !strings.Contains(reason, "from EPEL are not matched yet") || status["rocky"].Unmatched != "" {
		t.Errorf("without EPEL's advisories it looks clean: %s, %q", level, reason)
	}
	if level, reason := vulnLevel(status["other"], true, now); level != "no vulnerabilities" || !strings.Contains(reason, "Docker (docker-ce)") {
		t.Errorf("%s, %q", level, reason)
	}

	// Now it does.
	serve[bodhiEPEL9] = bodhiList("EPEL-9", [3]string{"FEDORA-EPEL-2026-bbbbbbbbbb", "CVE-2026-0009", "htop-3.1-1.el9"})
	f.s.rpmAdvisories = rpmadv.Index{Store: f.st}
	found, status = scan()
	const want = "htop FEDORA-EPEL-2026-bbbbbbbbbb high 3.1-1.el9 CVE-2026-0009;"
	if found["rocky"] != want || found["stream"] != want || status["rocky"].NotLookedUp() != "" {
		t.Errorf("%v %+v", found, status["rocky"])
	}
	if !strings.Contains(status["stream"].Unmatched, "CentOS publishes no") || status["stream"].EPELUnmatched != "" {
		t.Errorf("%+v", status["stream"])
	}

	// An outage after a restart: what was stored still answers, and says when
	// it is old.
	clear(serve)
	data, _, err := f.st.LoadAdvisoryFeed(f.ctx, "EPEL:9")
	if err != nil || f.st.SaveAdvisoryFeed(f.ctx, "EPEL:9", data, now.Add(-10*24*time.Hour)) != nil {
		t.Fatal(err)
	}
	f.s.rpmAdvisories = rpmadv.Index{Store: f.st}
	found, status = scan()
	if found["rocky"] != want || !strings.Contains(status["rocky"].Unmatched, "could not be updated since") || status["fedora"].NotLookedUp() != "" {
		t.Errorf("%v %+v", found, status["rocky"])
	}
}

// Packages from EPEL were left out before: what is found in them on the first
// scan that has its advisories is not news, but what comes later is.
func TestFirstEPELMatchIsNotAnnounced(t *testing.T) {
	f, _ := rpmFixture(t)
	serve := fakeFeeds(t, f)
	announced := func() (n int) {
		t.Helper()
		f.s.rpmAdvisories = rpmadv.Index{Store: f.st}
		if err := f.s.runVulnScan(f.ctx); err != nil {
			t.Fatal(err)
		}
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
		if err := f.st.SetSetting(f.ctx, k, "done", "test"); err != nil {
			t.Fatal(err)
		}
	}
	f.host = f.linuxHost("rocky", "9.3", opensslLibs("99.el9", "9"), proto.InstalledApp{Name: "htop", Version: "3.0-1.el9", Source: "htop", SourceVersion: "3.0-1.el9", Publisher: "Fedora Project"})
	// As the release before left it: matched, with nothing about EPEL.
	if err := f.st.RecordVulnAlerts(f.ctx, map[store.VulnAlertKey]int{{AgentID: f.host, VulnID: store.AlertMatched}: 1}); err != nil {
		t.Fatal(err)
	}
	first := [3]string{"FEDORA-EPEL-2026-bbbbbbbbbb", "CVE-2026-0009", "htop-3.1-1.el9"}
	serve[bodhiEPEL9] = bodhiList("EPEL-9", first)
	if n := announced(); n != 0 {
		t.Errorf("the first scan with EPEL announced %d", n)
	}
	if err := f.st.SaveAdvisoryFeed(f.ctx, "EPEL:9", []byte{}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	serve[bodhiEPEL9] = bodhiList("EPEL-9", first, [3]string{"FEDORA-EPEL-2026-cccccccccc", "CVE-2026-0010", "htop-3.2-1.el9"})
	if n := announced(); n != 1 {
		t.Errorf("a new vulnerability in EPEL: %d", n)
	}
}
