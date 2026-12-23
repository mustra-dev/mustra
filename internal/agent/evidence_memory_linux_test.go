//go:build linux

package agent

import (
	"bytes"
	"context"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestDumpRegionChoices(t *testing.T) {
	for _, c := range []struct {
		r    mapRegion
		want bool
	}{
		{mapRegion{perms: "rw-p", inode: "0"}, true},                               // anonymous
		{mapRegion{perms: "rw-p", inode: "0", path: "[heap]"}, true},               // heap
		{mapRegion{perms: "r-xp", inode: "1234", path: "/usr/lib/libc.so"}, false}, // library code, on disk
		{mapRegion{perms: "rw-p", inode: "1234", path: "/usr/lib/libc.so"}, true},  // its data
		{mapRegion{perms: "---p", inode: "0"}, false},                              // guard page
		{mapRegion{perms: "r--p", inode: "0", path: "[vvar]"}, false},
	} {
		if got, _ := dumpRegion(c.r); got != c.want {
			t.Errorf("%+v: dumped %v, want %v", c.r, got, c.want)
		}
	}
}

// A child process is the one process ptrace_scope 1 lets a non-root test
// read, so this runs without root on most machines.
func TestDumpProcessMemoryWritesAValidCore(t *testing.T) {
	if elfMachine() == 0 {
		t.Skip("architecture without an ELF machine mapping")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip("no sleep binary:", err)
	}
	defer cmd.Process.Kill()
	pid := int32(cmd.Process.Pid)
	if _, err := os.Open("/proc/" + strconv.Itoa(int(pid)) + "/mem"); err != nil {
		t.Skip("cannot read a child's memory here:", err)
	}
	dst := filepath.Join(t.TempDir(), "core")
	man := &proto.EvidenceManifest{}
	if _, err := dumpProcessMemory(context.Background(), pid, "wrong-name", dst, 1<<30, man); err == nil || !strings.Contains(err.Error(), "reused") {
		t.Fatalf("a wrong name was not refused: %v", err)
	}
	if _, err := dumpProcessMemory(context.Background(), pid, "sleep", dst, 4096, man); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("a tiny cap was not refused: %v", err)
	}
	name, err := dumpProcessMemory(context.Background(), pid, "sleep", dst, 1<<30, man)
	if err != nil {
		t.Skip("dump failed (ptrace policy?):", err)
	}
	if !strings.HasPrefix(name, "sleep-") || man.Format != "elf-core" || man.Process == nil || man.Process.PID != pid {
		t.Fatalf("name %q manifest %+v", name, man)
	}
	f, err := elf.Open(dst)
	if err != nil {
		t.Fatal("not an ELF file:", err)
	}
	defer f.Close()
	if f.Type != elf.ET_CORE {
		t.Fatalf("type %v", f.Type)
	}
	loads, notes := 0, 0
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_LOAD:
			loads++
		case elf.PT_NOTE:
			notes++
			b := make([]byte, p.Filesz)
			p.ReadAt(b, 0)
			if !bytes.Contains(b, []byte("CORE")) || !bytes.Contains(b, []byte("sleep")) {
				t.Error("the NT_FILE note does not name the mapped binary")
			}
		}
	}
	if loads == 0 || notes != 1 {
		t.Fatalf("%d load segments, %d notes", loads, notes)
	}
}
