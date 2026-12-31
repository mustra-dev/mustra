package server

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/store"
)

// The names and versions are those of real packages (Debian 11 to 13, Ubuntu
// 22.04 and 24.04): a signed kernel is built from a source of its own, under
// which nobody files advisories.
func TestSignedKernelsAreLookedUpAsTheKernel(t *testing.T) {
	for _, c := range []struct{ name, source, version, wantName, wantVersion string }{
		{"linux-image-6.1.0-60-amd64", "linux-signed-amd64", "6.1.196+1", "linux", "6.1.196-1"},
		{"linux-image-6.12.9+bpo-arm64", "linux-signed-arm64", "6.12.9+1~bpo12+1", "linux", "6.12.9-1~bpo12+1"},
		{"linux-image-6.1.0-0.deb11.40-amd64", "linux-signed-6.1-amd64", "6.1.153+1~deb11u1", "linux-6.1", "6.1.153-1~deb11u1"},
		{"linux-image-6.8.0-163-generic", "linux-signed", "6.8.0-163.163", "linux", "6.8.0-163.163"},
		{"linux-image-7.0.0-56-generic", "linux-signed-hwe-7.0", "7.0.0-56.56~24.04.1", "linux-hwe-7.0", "7.0.0-56.56~24.04.1"},
		{"linux-image-6.8.0-1050-aws", "linux-signed-aws", "6.8.0-1050.53", "linux-aws", "6.8.0-1050.53"},
		{"linux-image-unsigned-6.8.0-163-generic", "linux", "6.8.0-163.163", "linux", "6.8.0-163.163"},
		{"linux-image-generic", "linux-meta", "6.8.0-163.163", "linux-meta", "6.8.0-163.163"},
		{"grub-efi-amd64-signed", "grub-efi-amd64-signed", "1+2.06+13+deb12u1", "grub-efi-amd64-signed", "1+2.06+13+deb12u1"},
	} {
		n, v := scanSource(proto.InstalledApp{Name: c.name, Version: "x", Source: c.source, SourceVersion: c.version})
		if n != c.wantName || v != c.wantVersion {
			t.Errorf("%s: %s %s, want %s %s", c.name, n, v, c.wantName, c.wantVersion)
		}
	}
}

func TestDebKernelsThatCount(t *testing.T) {
	app := func(name, version string) proto.InstalledApp { return proto.InstalledApp{Name: name, Version: version} }
	debian := []proto.InstalledApp{app("linux-image-amd64", "6.1.196-1"), app("linux-image-6.1.0-60-amd64", "6.1.196-1"),
		app("linux-image-6.1.0-9-amd64", "6.1.27-1"), app("bash", "5")}
	ubuntu := []proto.InstalledApp{app("linux-image-generic", "6.8.0-163.163"), app("linux-image-unsigned-6.8.0-45-generic", "6.8.0-45.45"),
		app("linux-image-6.8.0-163-generic", "6.8.0-163.163")}
	for _, c := range []struct {
		what, running string
		apps          []proto.InstalledApp
		want          string
	}{
		{"the running one, though older", "6.1.0-9-amd64", debian, "linux-image-6.1.0-9-amd64 bash"},
		{"the running one", "6.1.0-60-amd64", debian, "linux-image-6.1.0-60-amd64 bash"},
		{"not known: the newest", "", debian, "linux-image-6.1.0-60-amd64 bash"},
		{"a container on another kernel", "7.0.14-36-pve", debian, "linux-image-6.1.0-60-amd64 bash"},
		{"unsigned", "6.8.0-45-generic", ubuntu, "linux-image-unsigned-6.8.0-45-generic"},
		{"another vendor's kernel runs", "6.8.12-4-pve", append(slices.Clone(debian), app("proxmox-kernel-6.8.12-4-pve-signed", "6.8.12-4")), "bash proxmox-kernel-6.8.12-4-pve-signed"},
		{"only the package that brings one", "", []proto.InstalledApp{app("linux-image-686-pae", "6.1.196-1")}, "linux-image-686-pae"},
	} {
		in := slices.Clone(c.apps)
		var got []string
		for _, a := range debKernelsThatCount(c.apps, c.running) {
			got = append(got, a.Name)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v, want %s", c.what, got, c.want)
		}
		if !slices.Equal(in, c.apps) {
			t.Errorf("%s: the endpoint's list was changed", c.what)
		}
	}
}

// Whole scans: each endpoint has findings for the kernel it runs, under its own
// release, and none for the others or for what is only built with it.
func TestVulnScanFindsTheRunningKernel(t *testing.T) {
	f := newMCPFixture(t)
	f.s.debsec = debsec.NewIndex()
	fakeOSV(t, map[string]fakeAdvisory{
		"DEBIAN-CVE-2026-8001": {"kernel flaw", []string{"CVE-2026-8001"}, []fakeFix{{"Debian:12", "linux", "6.1.190-1"}}},
		"DEBIAN-CVE-2026-8002": {"another release's", []string{"CVE-2026-8002"}, []fakeFix{{"Debian", "linux", "9"}, {"Debian:13", "linux", "9"}}},
		"UBUNTU-CVE-2026-8003": {"kernel flaw", []string{"CVE-2026-8003"}, []fakeFix{{"Ubuntu:24.04", "linux-hwe-7.0", "7.0.0-60.60"}}},
	}, "Debian:12", "Ubuntu:24.04")
	kernel := func(name, version, source, sourceVersion string) proto.InstalledApp {
		return proto.InstalledApp{Name: name, Version: version, Source: source, SourceVersion: sourceVersion}
	}
	debian := []proto.InstalledApp{
		kernel("linux-image-amd64", "6.1.196-1", "linux-signed-amd64", "6.1.196+1"),
		kernel("linux-image-6.1.0-60-amd64", "6.1.196-1", "linux-signed-amd64", "6.1.196+1"),
		kernel("linux-image-6.1.0-9-amd64", "6.1.27-1", "linux-signed-amd64", "6.1.27+1"),
		kernel("linux-headers-6.1.0-9-amd64", "6.1.27-1", "linux", "6.1.27-1"),
	}
	behind := f.linuxHost("debian", "12.5", debian...)
	current := f.linuxHost("debian", "12.5", debian...)
	sid := f.linuxHost("debian", "forky/sid", debian...)
	ubuntu := f.linuxHost("ubuntu", "24.04",
		kernel("linux-image-7.0.0-56-generic", "7.0.0-56.56~24.04.1", "linux-signed-hwe-7.0", "7.0.0-56.56~24.04.1"),
		kernel("linux-modules-7.0.0-56-generic", "7.0.0-56.56~24.04.1", "linux-hwe-7.0", "7.0.0-56.56~24.04.1"),
		kernel("linux-hwe-7.0-headers-7.0.0-56", "7.0.0-56.56~24.04.1", "linux-hwe-7.0", "7.0.0-56.56~24.04.1"))
	c, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(f.ctx)
	for id, running := range map[string]string{behind: "6.1.0-9-amd64", current: "6.1.0-60-amd64", sid: "6.1.0-9-amd64", ubuntu: "7.0.0-56-generic"} {
		if _, err := c.Exec(f.ctx, `UPDATE agents SET kernel_version = $2 WHERE agent_id = $1`, id, running); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.s.runVulnScan(f.ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := f.st.ListAllAgentVulnerabilities(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, r := range rows {
		got[r.AgentID] = append(got[r.AgentID], r.PackageName+" "+r.VulnID)
	}
	for id, want := range map[string]string{
		behind:  "linux-image-6.1.0-9-amd64 DEBIAN-CVE-2026-8001",
		current: "", sid: "",
		ubuntu: "linux-image-7.0.0-56-generic UBUNTU-CVE-2026-8003",
	} {
		if strings.Join(got[id], ", ") != want {
			t.Errorf("found %q, want %q", got[id], want)
		}
	}
}

// Kernels that an earlier version did not match are not news on an endpoint
// that was already being scanned.
func TestKernelsMatchedForTheFirstTimeAreNotAnnounced(t *testing.T) {
	f := newMCPFixture(t)
	known, added := f.linuxHost("debian", "12"), f.linuxHost("debian", "12")
	for _, id := range []string{known, added} {
		if err := f.st.RecordVulnScanStatus(f.ctx, store.VulnScanStatus{AgentID: id}); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[store.VulnAlertKey]int{{AgentID: known, VulnID: store.AlertMatched}: 1}
	first, err := f.s.newlyMatchedEndpoints(f.ctx, seen)
	if err != nil {
		t.Fatal(err)
	}
	if !first.kernels[known] || first.kernels[added] {
		t.Errorf("quiet about kernels on the known endpoint: %v, on the new one: %v; want true, false", first.kernels[known], first.kernels[added])
	}
	for k, v := range first.marks {
		seen[k] = v
	}
	if again, err := f.s.newlyMatchedEndpoints(f.ctx, seen); err != nil || again.kernels[known] {
		t.Errorf("still quiet the second time (%v)", err)
	}
}
