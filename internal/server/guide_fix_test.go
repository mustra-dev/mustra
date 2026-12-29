package server

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// The system disk only, and only when little is left both as a share and in
// gigabytes: 5% of a large disk is no problem, nor is a small disk that
// always runs nearly full with room to spare.
func TestFullSystemDisk(t *testing.T) {
	disk := func(mount string, total, free float64) proto.DiskInfo {
		return proto.DiskInfo{Mountpoint: mount, TotalGB: total, FreeGB: free}
	}
	for name, c := range map[string]struct {
		os    string
		disks []proto.DiskInfo
		want  string
	}{
		"windows":            {"windows", []proto.DiskInfo{disk(`D:\`, 100, 1), disk(`C:\`, 100, 2)}, `C:\`},
		"windows bare":       {"windows", []proto.DiskInfo{disk("c:", 100, 2)}, "c:"},
		"linux":              {"linux", []proto.DiskInfo{disk("/data", 100, 1), disk("/", 50, 1)}, "/"},
		"another disk only":  {"linux", []proto.DiskInfo{disk("/", 50, 25), disk("/data", 100, 1)}, ""},
		"macos data volume":  {"darwin", []proto.DiskInfo{disk("/", 250, 3), disk("/System/Volumes/Data", 250, 3)}, "/System/Volumes/Data"},
		"large disk, 80 GB":  {"linux", []proto.DiskInfo{disk("/", 2000, 80)}, ""},
		"small disk, a half": {"linux", []proto.DiskInfo{disk("/", 8, 4)}, ""},
		"no size reported":   {"linux", []proto.DiskInfo{disk("/", 0, 0)}, ""},
	} {
		got := ""
		if d := fullSystemDisk(c.os, c.disks); d != nil {
			got = d.Mountpoint
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// A fix is offered only for what the gallery can fix, on the endpoint the
// item is about.
func TestFixForGuide(t *testing.T) {
	f := fixForGuide(store.GuideNotification{SubjectKey: "endpoint:disk:agt-1"})
	if f == nil || f.AgentID != "agt-1" || f.Remediation != "free-disk-space" || f.Name == "" {
		t.Fatalf("low disk space: %+v", f)
	}
	for _, key := range []string{"endpoint:offline:agt-1", "patch:disk:agt-1", ""} {
		if f := fixForGuide(store.GuideNotification{SubjectKey: key}); f != nil {
			t.Errorf("%q offers %+v", key, f)
		}
	}
	// Both entries the Anomalies page links to are in the gallery.
	for _, id := range []string{"free-disk-space", "restart-service"} {
		if galleryFix(id, "agt-1") == nil {
			t.Errorf("the gallery has no %s", id)
		}
	}
}
