//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestWiredCards(t *testing.T) {
	root := t.TempDir()
	add := func(name, kind, uevent string, dirs ...string) {
		for _, d := range append(dirs, ".") {
			if err := os.MkdirAll(filepath.Join(root, name, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.WriteFile(filepath.Join(root, name, "type"), []byte(kind+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(root, name, "uevent"), []byte(uevent), 0o644)
	}
	add("enp3s0", "1", "INTERFACE=enp3s0\n", "device")
	add("wlp2s0", "1", "DEVTYPE=wlan\n", "device", "wireless")
	add("wwan0", "1", "DEVTYPE=wwan\n", "device")
	add("br0", "1", "DEVTYPE=bridge\n")
	add("ib0", "32", "", "device")
	add("lo", "772", "")
	if got := wiredCards(root); !slices.Equal(got, []string{"enp3s0"}) {
		t.Errorf("wired cards %v", got)
	}
}

// The driver of a virtual or missing interface cannot answer, which is an
// error and never a state.
func TestEthtoolWakeErrors(t *testing.T) {
	for _, name := range []string{"lo", "mustra-none", "a-name-longer-than-the-kernel-takes"} {
		if s, e, err := ethtoolWake(name); err == nil {
			t.Errorf("%s answered %#x %#x", name, s, e)
		}
	}
}
