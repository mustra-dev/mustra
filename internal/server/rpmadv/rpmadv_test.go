package rpmadv

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const amazonSample = `<?xml version="1.0"?><updates>
<update type="security"><id>ALAS2023-2026-0001</id><severity>Important</severity>
 <references><reference id="CVE-2026-0001" type="cve"/><reference id="CVE-2026-0001" type="cve"/><reference id="x"/></references>
 <pkglist><collection><package name="curl-minimal" epoch="0" version="8.5.0" release="1.amzn2023.0.4" arch="x86_64"/>
 <package name="curl" epoch="0" version="8.5.0" release="1.amzn2023.0.5" arch="aarch64"/>
 <package name="curl" epoch="0" version="8.5.0" release="1.amzn2023.0.4" arch="x86_64"/>
 <package name="curl-debuginfo" epoch="0" version="8.5.0" release="1.amzn2023.0.4" arch="x86_64"/></collection></pkglist></update>
<update type="security"><id>ALAS2023-2026-0002</id><severity>Medium</severity>
 <pkglist><collection><package name="openssl-libs" epoch="1" version="3.0.8" release="1.amzn2023.0.12" arch="x86_64"/></collection></pkglist></update>
<update type="bugfix"><id>ALAS2023-2026-0003</id><pkglist><collection><package name="curl" epoch="0" version="99" release="1"/></collection></pkglist></update>
<update type="security"><id>"&gt;evil</id><pkglist><collection><package name="curl" epoch="0" version="99" release="1"/></collection></pkglist></update>
</updates>`

const oracleBase = `<updates>
<update type="security"><id>ELSA-2026-0001</id><title> openssl security update</title><severity>Moderate</severity>
 <references><reference id="CVE-2026-0001" type="cve"/></references>
 <pkglist><collection><package name="openssl-libs" epoch="1" version="3.5.0" release="2.0.1.el9_7" arch="x86_64"/>
 <package name="openssl-libs" epoch="1" version="3.5.0" release="1.el9_7" arch="aarch64"/>
 <package name="openssl" epoch="1" version="3.5.0" release="2.0.1.el9_7" arch="src"/></collection></pkglist></update>
<update type="bugfix"><id>ELBA-2026-0002</id><pkglist><collection><package name="nginx" epoch="2" version="1.20.1" release="9.el9" arch="src"/>
 <package name="nginx" epoch="2" version="1.20.1" release="9.el9" arch="x86_64"/></collection></pkglist></update>
</updates>`

const oracleAppstream = `<updates>
<update type="security"><id>ELSA-2026-0001</id><title> openssl security update</title><severity>Moderate</severity>
 <pkglist><collection><package name="openssl-devel" epoch="1" version="3.5.0" release="2.0.1.el9_7" arch="x86_64"/></collection></pkglist></update>
<update type="security"><id>ELSA-2026-0003-1</id><title>nodejs:20 security update</title><severity>Important</severity>
 <pkglist><collection><module name="nodejs" stream="20" version="1" context="9" arch="x86_64"/>
 <package name="nodejs" epoch="1" version="20.9" release="1.module+el9.7.0+1+a" arch="x86_64"/></collection>
 <collection><module name="nodejs" stream="22"/><package name="nodejs" epoch="1" version="22.2" release="1.module+el9.7.0+1+a" arch="x86_64"/></collection></pkglist></update>
</updates>`

const oracleUEK = `<updates><update type="security"><id>ELSA-2026-50001</id><title>Unbreakable Enterprise kernel security update</title><severity>Important</severity>
 <pkglist><collection><package name="kernel-uek-core" epoch="0" version="5.15.0" release="326.1.el9uek" arch="x86_64"/></collection></pkglist></update>
<update type="security"><id>ELBA-2026-50003</id><title>Unbreakable Enterprise kernel bug fix update</title>
 <pkglist><collection><package name="kernel-uek-core" epoch="0" version="5.15.0" release="327.1.el9uek" arch="x86_64"/></collection></pkglist></update>
<update type="security"><id>ELSA-2026-50002</id><title>Unbreakable Enterprise kernel security update</title><severity>Important</severity>
 <pkglist><collection><package name="kernel-uek-core" epoch="0" version="6.12.0" release="200.1.el9uek" arch="x86_64"/></collection></pkglist></update></updates>`

type answers map[string]string

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := a[r.URL.String()]
	code := 200
	if !ok {
		code = 404
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func (a answers) with(change map[string]string) answers {
	out := maps.Clone(a)
	maps.Copy(out, change)
	return out
}

func serve(t *testing.T, a answers) {
	t.Helper()
	old := client.Transport
	client.Transport = a
	t.Cleanup(func() { client.Transport = old })
}

func repomd(href, sum string) string {
	return `<repomd><data type="primary"/><data type="updateinfo"><checksum type="sha256">` + sum + `</checksum><location href="` + href + `"/></data></repomd>`
}

func packed(content string) (body, sum string) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(content))
	_ = zw.Close()
	s := sha256.Sum256(b.Bytes())
	return b.String(), hex.EncodeToString(s[:])
}

func (a answers) repository(base, content string) {
	body, sum := packed(content)
	a[base+"repodata/repomd.xml"], a[base+"repodata/updateinfo.xml.gz"] = repomd("repodata/updateinfo.xml.gz", sum), body
}

func oracle9() answers {
	a := answers{}
	for _, repo := range oracleRepositories("9", "x86_64") {
		content := map[string]string{"baseos/latest": oracleBase, "appstream": oracleAppstream, "UEKR7": oracleUEK}[repo]
		if content == "" {
			content = "<updates/>"
		}
		a.repository(oracleRepos+"9/"+repo+"/x86_64/", content)
	}
	return a
}

func ids(found []Finding) string {
	var out []string
	for _, f := range found {
		out = append(out, f.ID+" "+f.Fixed)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

const amazon = "Amazon Linux:2023"

func TestAmazon(t *testing.T) {
	base := amazonHost + "al2023/core/guids/abc/x86_64/"
	good := answers{amazonMirrorList: base + "\n"}
	good.repository(base, amazonSample)
	serve(t, good)
	ix := &Index{}
	if err := ix.Refresh(t.Context(), amazon); err != nil || !ix.Loaded(amazon) {
		t.Fatal(err)
	}
	got := ix.Lookup(amazon, "curl", "8.5.0-1.amzn2023.0.3")
	if len(got) != 1 || got[0].ID != "ALAS2023-2026-0001" || got[0].Severity != "high" || got[0].Fixed != "8.5.0-1.amzn2023.0.4" ||
		!slices.Equal(got[0].CVEIDs, []string{"CVE-2026-0001"}) || got[0].Summary != "Security update for curl" {
		t.Fatalf("%+v", got)
	}
	for _, c := range [][2]string{{"curl", "8.5.0-1.amzn2023.0.4"}, {"openssl-libs", "1:3.0.8-1.amzn2023.0.12"}, {"curl-debuginfo", "1-1"}, {"other", "1-1"}} {
		if got := ix.Lookup(amazon, c[0], c[1]); len(got) != 0 {
			t.Errorf("%v: %+v", c, got)
		}
	}
	if got := ix.Lookup(amazon, "openssl-libs", "1:3.0.8-1.amzn2023.0.3"); len(got) != 1 {
		t.Errorf("an epoch hides a finding: %+v", got)
	}

	_, sum := packed(amazonSample)
	for name, change := range map[string]map[string]string{
		"another host":           {amazonMirrorList: "https://evil.example/"},
		"another host by prefix": {amazonMirrorList: "https://cdn.amazonlinux.com.evil.example/"},
		"a wrong checksum":       {base + "repodata/repomd.xml": repomd("repodata/updateinfo.xml.gz", strings.Repeat("0", 64))},
		"a file elsewhere":       {base + "repodata/repomd.xml": repomd("../../../x", sum)},
		"no advisories file":     {base + "repodata/repomd.xml": "<repomd/>"},
	} {
		client.Transport = good.with(change)
		if err := ix.Refresh(t.Context(), amazon); err == nil {
			t.Errorf("%s is accepted", name)
		}
		if len(ix.Lookup(amazon, "curl", "8.5.0-1.amzn2023.0.3")) != 1 {
			t.Errorf("%s: what was known is gone", name)
		}
	}
}

func TestOracle(t *testing.T) {
	const ol9 = "Oracle Linux:9:x86_64"
	good := oracle9()
	serve(t, good)
	ix := &Index{}
	if err := ix.Refresh(t.Context(), ol9); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"openssl-libs", "1:3.0.7-27.0.1.el9", "ELSA-2026-0001 1:3.5.0-2.0.1.el9_7"},
		// Only the other architecture's build is as old as that.
		{"openssl-libs", "1:3.5.0-1.el9_7", "ELSA-2026-0001 1:3.5.0-2.0.1.el9_7"},
		{"openssl-devel", "1:3.0.7-27.0.1.el9", "ELSA-2026-0001 1:3.5.0-2.0.1.el9_7"},
		{"openssl-libs", "1:3.5.0-2.0.1.el9_7", ""},
		{"nginx", "2:1.0-1.el9", ""}, // a bug fix
		{"nodejs", "1:18.0-1.module+el9+1", "ELSA-2026-0003-1 1:20.9-1.module+el9.7.0+1+a, ELSA-2026-0003-1 1:22.2-1.module+el9.7.0+1+a"},
		{"kernel-uek-core", "5.15.0-100.el9uek", "ELBA-2026-50003 5.15.0-327.1.el9uek, ELSA-2026-50001 5.15.0-326.1.el9uek"},
		{"kernel-uek-core", "6.12.0-100.el9uek", "ELSA-2026-50002 6.12.0-200.1.el9uek"},
	} {
		if got := ids(ix.Lookup(ol9, c[0], c[1])); got != c[2] {
			t.Errorf("%s %s: %q, want %q", c[0], c[1], got, c[2])
		}
	}
	if a := ix.Lookup(ol9, "openssl-libs", "1-1"); a[0].Summary != "openssl security update" || a[0].Severity != "medium" || a[0].CVEIDs[0] != "CVE-2026-0001" {
		t.Errorf("%+v", a)
	}
	if m := ix.Lookup(ol9, "nodejs", "1-1.module+el9"); m[0].Module != "nodejs:20" && m[1].Module != "nodejs:20" {
		t.Errorf("%+v", m)
	}
	if !ix.KernelLine(ol9, "kernel-uek-core", "6.12.0-1") || ix.KernelLine(ol9, "kernel-uek-core", "7.4.0-1") || !ix.KernelLine(ol9, "kernel-core", "7.4.0-1") {
		t.Error("the lines of Oracle's kernel are not told apart")
	}
	// One repository of several is no answer.
	client.Transport = good.with(map[string]string{oracleRepos + "9/appstream/x86_64/repodata/repomd.xml": "<repomd/>"})
	if err := (&Index{}).Refresh(t.Context(), ol9); err == nil {
		t.Error("advisories without a repository's are accepted")
	}
}

func bodhiUpdate(id, release, severity, bug string, nvrs ...string) string {
	var builds []string
	for _, n := range nvrs {
		epoch := "0"
		if e, rest, ok := strings.Cut(n, "|"); ok {
			epoch, n = e, rest
		}
		builds = append(builds, fmt.Sprintf(`{"nvr":%q,"type":"rpm","epoch":%s}`, n, epoch))
	}
	return fmt.Sprintf(`{"updateid":%q,"type":"security","status":"stable","severity":%q,"notes":"Not CVE-2026-9999","date_pushed":"2026-12-20 01:02:03","release":{"name":%q},"bugs":[{"title":%q}],"builds":[%s]}`,
		id, severity, release, bug, strings.Join(builds, ","))
}

func bodhiAnswer(pages, total int, updates ...string) string {
	return fmt.Sprintf(`{"pages":%d,"total":%d,"updates":[%s]}`, pages, total, strings.Join(updates, ","))
}

func bodhiURL(release, since string, page int) string {
	if since != "" {
		since = "&pushed_since=" + since
	}
	return fmt.Sprintf("%supdates/?page=%d%s&releases=%s&rows_per_page=100&status=stable&type=security", bodhiHost, page, since, release)
}

type memory map[string][]byte

func (m memory) LoadAdvisoryFeed(_ context.Context, name string) ([]byte, time.Time, error) {
	return m[name], time.Now().Add(-25 * time.Hour), nil
}
func (m memory) SaveAdvisoryFeed(_ context.Context, name string, data []byte, _ time.Time) error {
	m[name] = data
	return nil
}

func TestBodhi(t *testing.T) {
	first := bodhiUpdate("FEDORA-2026-aaaaaaaaaa", "F44", "urgent", "CVE-2026-0001 chromium: bad", "chromium-150.0-1.fc44")
	second := bodhiUpdate("FEDORA-2026-bbbbbbbbbb", "F44", "unspecified", "new version", "32|bind-9.18-1.fc44", "bind-dyndb-ldap-11-3.fc44")
	third := bodhiUpdate("FEDORA-2026-cccccccccc", "F44", "low", "CVE-2026-0003", "chromium-151.0-1.fc44")
	good := answers{bodhiURL("F44", "", 1): bodhiAnswer(2, 2, first), bodhiURL("F44", "", 2): bodhiAnswer(2, 2, second)}
	serve(t, good)
	kept := memory{}
	ix := &Index{Store: kept}
	if err := ix.Refresh(t.Context(), "Fedora:44"); err != nil {
		t.Fatal(err)
	}
	if got := ids(ix.Lookup("Fedora:44", "chromium", "149.0-1.fc44")); got != "FEDORA-2026-aaaaaaaaaa 150.0-1.fc44" {
		t.Error(got)
	}
	b := ix.Lookup("Fedora:44", "bind", "32:9.16-1.fc44")
	if len(b) != 1 || b[0].Fixed != "32:9.18-1.fc44" || b[0].Severity != "" || b[0].Summary != "Security update for bind, bind-dyndb-ldap" || !slices.Equal(b[0].CVEIDs, []string{"CVE-2026-9999"}) {
		t.Errorf("%+v", b)
	}

	// After a restart what was stored answers, and only the news is fetched.
	client.Transport = answers{bodhiURL("F44", "2026-12-17", 1): bodhiAnswer(1, 1, third)}
	ix = &Index{Store: kept}
	if stale, err := ix.Stale(t.Context(), "Fedora:44"); !stale || err != nil || !ix.Loaded("Fedora:44") {
		t.Fatal(stale, err)
	}
	if err := ix.Refresh(t.Context(), "Fedora:44"); err != nil {
		t.Fatal(err)
	}
	if got := ids(ix.Lookup("Fedora:44", "chromium", "149.0-1.fc44")); got != "FEDORA-2026-aaaaaaaaaa 150.0-1.fc44, FEDORA-2026-cccccccccc 151.0-1.fc44" {
		t.Error(got)
	}
	if stale, _ := ix.Stale(t.Context(), "Fedora:44"); stale {
		t.Error("fetched again at once")
	}

	// A list that is short is not taken for the whole.
	client.Transport = answers{bodhiURL("F45", "", 1): bodhiAnswer(1, 2, first)}
	if err := ix.Refresh(t.Context(), "Fedora:45"); err == nil || ix.Loaded("Fedora:45") {
		t.Error("an incomplete list is accepted")
	}
	client.Transport = answers{bodhiURL("F46", "", 1): bodhiAnswer(0, 0)}
	if err := ix.Refresh(t.Context(), "Fedora:46"); err == nil || ix.Loaded("Fedora:46") {
		t.Error("a release without advisories counts as covered")
	}
}

func TestEPEL10(t *testing.T) {
	serve(t, answers{
		bodhiHost + "releases/?rows_per_page=100&name=EPEL-10.%25": `{"releases":[{"name":"EPEL-10.2"},{"name":"EPEL-10.3"},{"name":"EPEL-10.4"},{"name":"x"}]}`,
		bodhiURL("EPEL-10.2", "", 1):                               bodhiAnswer(1, 1, bodhiUpdate("FEDORA-EPEL-2026-aaaaaaaaaa", "EPEL-10.2", "high", "CVE-2026-0001", "x-1.0-5.el10_2")),
		bodhiURL("EPEL-10.3", "", 1):                               bodhiAnswer(1, 1, bodhiUpdate("FEDORA-EPEL-2026-bbbbbbbbbb", "EPEL-10.3", "high", "CVE-2026-0001", "x-1.0-3.el10_3")),
		bodhiURL("EPEL-10.4", "", 1):                               bodhiAnswer(1, 1, bodhiUpdate("FEDORA-EPEL-2026-cccccccccc", "EPEL-10.4", "high", "CVE-2026-0001", "x-2.0-1.el10_4")),
	})
	ix := &Index{}
	if err := ix.Refresh(t.Context(), "EPEL:10"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"EPEL:10.3", "1.0-1.el10_2", "FEDORA-EPEL-2026-aaaaaaaaaa, FEDORA-EPEL-2026-bbbbbbbbbb"},
		{"EPEL:10.3", "1.0-3.el10_3", ""}, // the fix for 10.4 is not for it, nor 10.2's later build
		{"EPEL:10.2", "1.0-1.el10_2", "FEDORA-EPEL-2026-aaaaaaaaaa"},
		{"EPEL:10", "1.0-3.el10_3", "FEDORA-EPEL-2026-cccccccccc"},
	} {
		var got []string
		for _, f := range ix.Lookup(c[0], "x", c[1]) {
			got = append(got, f.ID)
		}
		if s := strings.Join(got, ", "); s != c[2] {
			t.Errorf("%v: %s", c, s)
		}
	}
}

func TestOracleRebuildOfEPEL(t *testing.T) {
	const rebuilt = "EPEL:9/Oracle Linux:9:x86_64"
	good := oracle9()
	good[bodhiURL("EPEL-9", "", 1)] = bodhiAnswer(1, 1, bodhiUpdate("FEDORA-EPEL-2026-aaaaaaaaaa", "EPEL-9", "high", "CVE-2026-0001", "htop-3.4-1.el9", "nginx-9.0-1.el9"))
	serve(t, good)
	ix := &Index{}
	for i, name := range Feeds(rebuilt) {
		if err := ix.Refresh(t.Context(), name); err != nil {
			t.Fatal(err)
		}
		if ix.Loaded(rebuilt) != (i == 1) {
			t.Error("one of two feeds is enough")
		}
	}
	if got := ix.Lookup(rebuilt, "htop", "3.3-1.el9"); len(got) != 1 {
		t.Errorf("%+v", got)
	}
	if got := ix.Lookup(rebuilt, "nginx", "2.0-1.el9"); len(got) != 0 {
		t.Errorf("Oracle's own nginx is taken for EPEL's: %+v", got)
	}
}

func TestFeedNames(t *testing.T) {
	for eco, want := range map[string]int{"Amazon Linux:2023": 1, "Oracle Linux:9:x86_64": 1, "Oracle Linux:9:../..": 0, "Fedora:44": 1, "Fedora:4/4": 0, "EPEL:10.3": 1,
		"EPEL:9/Oracle Linux:9:x86_64": 2, "Rocky Linux:9": 0, "Debian:12": 0, "": 0} {
		if got := len(Feeds(eco)); got != want {
			t.Errorf("%q: %d feeds, want %d", eco, got, want)
		}
	}
	for id, want := range map[string]string{"ALAS2023-2026-1": "https://alas.aws.amazon.com/AL2023/ALAS2023-2026-1.html", "ELSA-2026-1-0": "https://linux.oracle.com/errata/ELSA-2026-1-0.html",
		"FEDORA-EPEL-2026-aaaaaaaaaa": "https://bodhi.fedoraproject.org/updates/FEDORA-EPEL-2026-aaaaaaaaaa", "RHSA-2026:1": "", "ELSA-2026-1/../x": ""} {
		if got := URL(id); got != want {
			t.Errorf("%s: %s", id, got)
		}
	}
}

func FuzzUpdateinfo(f *testing.F) {
	for _, s := range []string{amazonSample, oracleBase, oracleAppstream, oracleUEK, "<updates><update type='security'><id>ALAS2023-2026-1</id><pkglist><collection><package name='a' version='~' release='^'/>"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c := newCollector(oracleIDRe, "x86_64")
		if c.parse(bytes.NewReader(data)) != nil {
			return
		}
		ix := &Index{feeds: map[string]*feed{"Oracle Linux:9:x86_64": newFeed(c.result(), time.Now())}}
		for name := range ix.feeds["Oracle Linux:9:x86_64"].byPackage {
			ix.Lookup("Oracle Linux:9:x86_64", name, "1-1")
		}
	})
}

func FuzzBodhi(f *testing.F) {
	f.Add([]byte(bodhiAnswer(1, 1, bodhiUpdate("FEDORA-2026-aaaaaaaaaa", "EPEL-10.2", "high", "CVE-2026-0001", "a-b-1.0-1.fc44", "5|c-1-1"))))
	f.Add([]byte(`{"updates":[{"updateid":"FEDORA-2026-aaaaaaaaaa","type":"security","status":"stable","builds":[{"nvr":"--","type":"rpm","epoch":-1}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := parseBodhi(data)
		if err != nil {
			return
		}
		ix := &Index{feeds: map[string]*feed{"EPEL:10": newFeed(saved{Advisories: p.advisories}, time.Now())}}
		for _, a := range p.advisories {
			for _, fix := range a.Fixes {
				ix.Lookup("EPEL:10.2", fix.Package, "1-1.el10_1")
			}
		}
	})
}
