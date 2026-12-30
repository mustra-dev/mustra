package agent

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestParseZypperUpdates(t *testing.T) {
	got, err := parseZypperUpdates([]byte(`<?xml version='1.0'?>
<stream>
<progress id="raw-refresh" name="Retrieving repository &apos;Main&apos; metadata" value="0"/>
<message type="info">Loading repository data...</message>
<update-status version="0.6">
<update-list>
<update name="openSUSE-SLE-15.6-2026-1" kind="patch" edition="1"/>
<update name="less" kind="package" edition="643-150600.3.9.1" edition-old="643-150600.3.3.1" arch="x86_64"><summary>Pager</summary><source url="http://x" alias="u"/></update>
<update name="kernel-default" kind="package" edition="6.4.0-2" edition-old="6.4.0-1" arch="x86_64"/>
<update name="kernel-firmware-all" kind="package" edition="2" edition-old="1"/>
</update-list>
</update-status>
</stream>`))
	want := []proto.PatchInfo{{Name: "less", CurrentVersion: "643-150600.3.3.1", NewVersion: "643-150600.3.9.1"},
		{Name: "kernel-default", CurrentVersion: "6.4.0-1", NewVersion: "6.4.0-2", RestartRequired: true}, {Name: "kernel-firmware-all", CurrentVersion: "1", NewVersion: "2"}}
	if err != nil || len(got) != len(want) || got[0].Name != want[0].Name || got[0].NewVersion != want[0].NewVersion || !got[1].RestartRequired || got[2].RestartRequired || got[1].CurrentVersion != "6.4.0-1" {
		t.Errorf("%+v, %v", got, err)
	}
	got, err = parseZypperUpdates([]byte(`<stream><install-summary>
<to-upgrade><solvable type="package" name="curl" edition="8.23.0-3.1" edition-old="8.22.0-1.1" summary="x"><description>a &amp; b</description></solvable>
<solvable type="product" name="openSUSE" edition="2" edition-old="1"/></to-upgrade>
<to-install><solvable type="package" name="libnew1" edition="1"/></to-install>
<to-remove><solvable type="package" name="libold1" edition="1"/></to-remove></install-summary></stream>`))
	if err != nil || len(got) != 1 || got[0].Name != "curl" || got[0].CurrentVersion != "8.22.0-1.1" {
		t.Errorf("a whole upgrade: %+v, %v", got, err)
	}
	if got, err := parseZypperUpdates([]byte(`<stream><message type="info">Nothing to do.</message></stream>`)); err != nil || got == nil || len(got) != 0 {
		t.Errorf("nothing to do: %+v, %v", got, err)
	}
	if _, err := parseZypperUpdates([]byte(`<stream><update kind="package" name="a"`)); err == nil {
		t.Error("a list cut short passed as complete")
	}
	if e := zypperErrors([]byte(`<stream><message type="info">a</message><message type="error">Root privileges are required.</message></stream>`)); e != ": Root privileges are required." {
		t.Errorf("%q", e)
	}
}

func FuzzParseZypperUpdates(f *testing.F) {
	f.Add([]byte(`<stream><update kind="package" name="a" edition="1"/><to-upgrade><solvable type="package" name="b"/></to-upgrade></stream>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseZypperUpdates(b)
		_ = zypperErrors(b)
	})
}

func TestZypperSystems(t *testing.T) {
	leap := map[string]string{"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}
	tumbleweed := map[string]string{"ID": "opensuse-tumbleweed", "ID_LIKE": "opensuse suse", "NAME": "openSUSE Tumbleweed"}
	for name, c := range map[string]struct {
		release map[string]string
		suse    bool
	}{"Leap": {leap, true}, "Tumbleweed": {tumbleweed, true}, "SLES": {map[string]string{"ID": "sles", "ID_LIKE": "suse"}, true},
		"Fedora with zypper": {map[string]string{"ID": "fedora"}, false}, "unknown": {nil, false}} {
		if zypperSystem(c.release) != c.suse {
			t.Errorf("%s: %v", name, !c.suse)
		}
	}
	const rw, ro = "overlay / overlay rw,relatime 0 0\n", "rootfs / rootfs rw 0 0\n/dev/sda2 / btrfs ro,relatime 0 0\n/dev/sda3 /var btrfs rw 0 0\n"
	pending := []proto.PatchInfo{{Name: "a"}, {Name: "b"}}
	for name, c := range map[string]struct {
		release map[string]string
		mounts  string
		names   []string
		says    string
	}{
		"Leap, one":        {leap, rw, []string{"a"}, ""},
		"Tumbleweed, one":  {tumbleweed, rw, []string{"a"}, "openSUSE Tumbleweed supports only full upgrades"},
		"Tumbleweed, each": {tumbleweed, rw, []string{"b", "a"}, ""},
		"Tumbleweed, all":  {tumbleweed, rw, nil, ""},
		"read-only":        {leap, ro, nil, "transactional-update"},
	} {
		if got := zypperRefusal(c.release, c.mounts, c.names, pending); (got == "") != (c.says == "") || !strings.Contains(got, c.says) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestLiveZypper installs updates for real. Run it in a throwaway container
// that has some: MUSTRA_LIVE_ZYPPER names two packages that are out of date.
func TestLiveZypper(t *testing.T) {
	names := strings.Fields(os.Getenv("MUSTRA_LIVE_ZYPPER"))
	if len(names) != 2 {
		t.Skip("set MUSTRA_LIVE_ZYPPER in a throwaway container")
	}
	ctx := context.Background()
	list := func() map[string]proto.PatchInfo {
		t.Helper()
		got, err := collectPatchesLinux(ctx, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]proto.PatchInfo{}
		for _, p := range got {
			out[p.Name] = p
		}
		return out
	}
	report := func(stage, detail string, attempt int) { slog.Info("progress", "stage", stage, "detail", detail) }
	version := func(n string) string {
		out, _ := exec.Command("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", n).Output()
		return string(out)
	}
	before := list()
	for _, n := range names {
		if p := before[n]; p.CurrentVersion != version(n) || p.NewVersion == "" {
			t.Fatalf("%s: listed as %+v, installed %s", n, p, version(n))
		}
	}
	res, err := applyPatchesLinux(ctx, nil, "", names[:1], report)
	if zypperRolling(hostOSRelease()) {
		if err == nil || !strings.Contains(err.Error(), "only full upgrades") {
			t.Errorf("one package: %v", err)
		}
	} else {
		if err != nil || version(names[0]) != before[names[0]].NewVersion || version(names[1]) != before[names[1]].CurrentVersion {
			t.Errorf("one package: %v; %s %s, %s %s\n%s", err, names[0], version(names[0]), names[1], version(names[1]), res.Output)
		}
		// Not "everything", either.
		if res, err := applyPatchesLinux(ctx, nil, "", []string{"no-such-package"}, report); err != nil || len(res.Notes) != 1 || version(names[1]) != before[names[1]].CurrentVersion {
			t.Errorf("a package that is not installed: %v, %q", err, res.Notes)
		}
	}
	if res, err = applyPatchesLinux(ctx, nil, "", nil, report); err != nil {
		t.Fatalf("everything: %v\n%s", err, res.Output)
	}
	t.Logf("restart %v, notes %q", res.RebootRequired, res.Notes)
	left := list()
	if slices.ContainsFunc(names, func(n string) bool { _, ok := left[n]; return ok }) || len(left) > 0 {
		t.Errorf("still listed: %v", left)
	}
}
