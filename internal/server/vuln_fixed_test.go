package server

import (
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestFixForTheInstalledRelease(t *testing.T) {
	d := store.VulnDetail{Affected: []store.VulnAffected{
		{Ecosystem: "Debian:12", Name: "openssh", Fixed: "1:9.2p1-2+deb12u3"}, {Ecosystem: "Debian:13", Name: "openssh", Fixed: "1:9.7p1-7"},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "openssh", Fixed: "1:8.9p1-3ubuntu0.10"}, {Ecosystem: "Ubuntu:Pro:16.04:LTS", Name: "openssh", Fixed: "1:7.2~esm1"},
		{Ecosystem: "Alpine:v3.22", Name: "openssh", Fixed: "9.8_p1-r0"}, {Ecosystem: "Alpine:v3.2", Name: "openssh", Fixed: "1"},
		{Ecosystem: "npm", Name: "ws", Fixed: "5.2.4"}, {Ecosystem: "npm", Name: "ws", Fixed: "8.17.1"}, {Ecosystem: "npm", Name: "ws", Fixed: "7.5.10"},
		{Ecosystem: "PyPI", Name: "flask-login", Fixed: "0.6.3"}, {Ecosystem: "Maven", Name: "org.a:b", Fixed: "2.0"},
	}}
	for _, c := range []struct{ release, name, version, want string }{
		{"Debian:13", "openssh", "1:9.6p1-1", "1:9.7p1-7"},
		{"Debian:12", "openssh", "1:9.2p1-2", "1:9.2p1-2+deb12u3"},
		{"Debian:11", "openssh", "1:8.4p1-5", ""}, // open there, whatever others have
		{"Debian:1", "openssh", "1", ""},
		{"Debian:13", "openssl", "3.0", ""},
		{"Ubuntu:22.04", "openssh", "1:8.9p1-3", "1:8.9p1-3ubuntu0.10"},
		{"Ubuntu:16.04", "openssh", "1:7.2", "1:7.2~esm1"},
		{"Alpine:v3.22", "openssh", "9.7_p1-r0", "9.8_p1-r0"},
		{"", "openssh", "1", ""},
	} {
		if got := osFix(d, c.release, c.name, c.version); got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.release, c.name, c.version, got, c.want)
		}
	}
	for _, c := range []struct{ ecosystem, name, version, want string }{
		{"npm", "ws", "8.0.0", "8.17.1"}, {"npm", "ws", "7.0.0", "7.5.10"}, {"npm", "ws", "4.1.0", "5.2.4"}, {"npm", "ws", "9.0.0", ""},
		{"PyPI", "Flask_Login", "0.5", "0.6.3"}, {"Go", "ws", "1", ""}, {"Maven", "org.a:b", "1.9", "2.0"},
	} {
		if got := componentFix(d, c.ecosystem, c.name, c.version); got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.ecosystem, c.name, c.version, got, c.want)
		}
	}
}

func TestAddFixes(t *testing.T) {
	got := ""
	for _, v := range []string{"", "1.2", "", "1.2", "1.3, 1.2", "2"} {
		got = addFixes(got, v)
	}
	if got != "1.2, 1.3, 2" {
		t.Error(got)
	}
}

// The version a finding is said to be fixed in is one the endpoint can get:
// that of its own release, and never one below what it has.
func TestScanNamesTheFixOfTheRelease(t *testing.T) {
	f := newMCPFixture(t)
	f.s.debsec = debsec.NewIndex()
	fakeOSV(t, map[string]fakeAdvisory{
		"DEBIAN-CVE-2025-15467": {summary: "openssl", fixes: []fakeFix{{"Debian:12", "openssl", "3.0.18-1~deb12u2"}, {"Debian:13", "openssl", "3.5.4-1~deb13u2"}, {"Debian", "openssl", "9"}}},
		"UBUNTU-CVE-2024-6387":  {summary: "openssh", fixes: []fakeFix{{"Ubuntu:22.04:LTS", "openssh", "1:8.9p1-3ubuntu0.10"}, {"Ubuntu:24.04:LTS", "openssh", "1:9.6p1-3ubuntu13.3"}, {"Ubuntu:24.04", "openssh", "1:9.6p1-3ubuntu13.3"}}},
		"GHSA-3h5v-q93c-6h6q":   {summary: "ws", fixes: []fakeFix{{"npm", "ws", "5.2.4"}, {"npm", "ws", "7.5.10"}, {"npm", "ws", "8.17.1"}}},
	}, "Debian:13", "Ubuntu:24.04")
	debian := f.linuxHost("debian", "13.2", proto.InstalledApp{Name: "libssl3t64", Version: "3.5.1-1", Source: "openssl", SourceVersion: "3.5.1-1"})
	ubuntu := f.linuxHost("ubuntu", "24.04", proto.InstalledApp{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13", Source: "openssh", SourceVersion: "1:9.6p1-3ubuntu13"})
	if err := f.st.ReplaceAgentSBOM(f.ctx, store.SBOMScan{AgentID: ubuntu, ScannedAt: time.Now(), ReceivedAt: time.Now()}, []store.SBOMComponentRow{
		{AgentID: ubuntu, Ecosystem: "npm", Name: "ws", Version: "8.0.0", Path: "/srv/a/node_modules/ws"},
		{AgentID: ubuntu, Ecosystem: "npm", Name: "ws", Version: "7.0.0", Path: "/srv/b/node_modules/ws"}}); err != nil {
		t.Fatal(err)
	}
	// As a server before this one cached it. It is read again.
	if err := f.st.UpsertVulnDetails(f.ctx, []store.VulnDetail{{VulnID: "GHSA-3h5v-q93c-6h6q", Summary: "ws", FixedVersions: map[string]string{"ws": "5.2.4"}}}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.runVulnScan(f.ctx); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		debian + " libssl3t64":     "3.5.4-1~deb13u2",
		ubuntu + " openssh-server": "1:9.6p1-3ubuntu13.3",
		ubuntu + " ws":             "7.5.10, 8.17.1",
	}
	for _, id := range []string{debian, ubuntu} {
		rows, err := f.st.ListAgentFindings(f.ctx, store.FindingFilter{AgentID: id})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			key := id + " " + r.PackageName
			if r.FixedVersion != want[key] {
				t.Errorf("%s %s: fixed in %q, want %q", r.PackageName, r.PackageVersion, r.FixedVersion, want[key])
			}
			delete(want, key)
		}
	}
	if len(want) > 0 {
		t.Errorf("not found: %v", want)
	}
	places, err := f.st.VulnerableComponentPlaces(f.ctx, "ws", 10)
	if err != nil || len(places) != 2 || !slices.Equal(places[0].FixedVersions, []string{"8.17.1"}) || !slices.Equal(places[1].FixedVersions, []string{"7.5.10"}) {
		t.Errorf("%+v %v", places, err)
	}
}
