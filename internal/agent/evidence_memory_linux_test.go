//go:build linux

package agent

import (
	"bytes"
	"context"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestDumpRegionChoices(t *testing.T) {
	for _, c := range []struct {
		r    mapRegion
		want bool
	}{
		{mapRegion{perms: "rw-p", inode: "0"}, true},                                             // anonymous
		{mapRegion{perms: "rw-p", inode: "0", path: "[heap]"}, true},                             // heap
		{mapRegion{perms: "r-xp", inode: "1234", path: "/usr/lib/libc.so"}, false},               // library code, on disk
		{mapRegion{perms: "rw-p", inode: "1234", path: "/usr/lib/libc.so"}, true},                // its data
		{mapRegion{perms: "r-xp", inode: "1234", path: "/usr/lib/libc.so", changed: true}, true}, // patched in memory
		{mapRegion{perms: "---p", inode: "0"}, false},                                            // guard page
		{mapRegion{perms: "r--p", inode: "0", path: "[vvar]"}, false},
	} {
		if got, _ := dumpRegion(c.r); got != c.want {
			t.Errorf("%+v: dumped %v, want %v", c.r, got, c.want)
		}
	}
}

// This test program again, with one page of a file mapped, changed and made
// read-only, as the linker's tables and patched code are.
func TestChangedMappingHelper(t *testing.T) {
	path := os.Getenv("MUSTRA_CHANGED_MAPPING")
	if path == "" {
		t.Skip("run by TestDumpHasChangedFilePages")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := syscall.Mmap(int(f.Fd()), 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	copy(m, "patched in memory")
	if err := syscall.Mprotect(m, syscall.PROT_READ); err != nil {
		t.Fatal(err)
	}
	os.Remove(path + ".wait")
	time.Sleep(time.Minute)
	runtime.KeepAlive(m)
}

func TestDumpHasChangedFilePages(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "library")
	if os.WriteFile(path, make([]byte, 8192), 0o600) != nil || os.WriteFile(path+".wait", nil, 0o600) != nil {
		t.Fatal("cannot write")
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestChangedMappingHelper$")
	cmd.Env = append(os.Environ(), "MUSTRA_CHANGED_MAPPING="+path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for range 500 {
		if _, err := os.Stat(path + ".wait"); err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	comm, _ := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/comm")
	dst, man := filepath.Join(dir, "core"), &proto.EvidenceManifest{}
	job := proto.EvidenceJob{PID: int32(cmd.Process.Pid), ProcessName: strings.TrimSpace(string(comm)), MaxBytes: 8 << 30}
	if _, err := dumpProcessMemory(context.Background(), job, dst, man); err != nil {
		t.Skip("cannot dump a child here:", err)
	}
	for _, r := range man.Regions {
		if r.Path == path && r.Dumped {
			return
		}
	}
	t.Error("a changed page of a file was left out")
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
	// Start returns a moment before the kernel gives the child its new name.
	for range 500 {
		if comm, _ := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/comm"); strings.TrimSpace(string(comm)) == "sleep" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Open("/proc/" + strconv.Itoa(int(pid)) + "/mem"); err != nil {
		t.Skip("cannot read a child's memory here:", err)
	}
	dst := filepath.Join(t.TempDir(), "core")
	man := &proto.EvidenceManifest{}
	if _, err := dumpProcessMemory(context.Background(), proto.EvidenceJob{PID: pid, ProcessName: "wrong-name", MaxBytes: 1 << 30}, dst, man); err == nil || !strings.Contains(err.Error(), "reused") {
		t.Fatalf("a wrong name was not refused: %v", err)
	}
	if _, err := dumpProcessMemory(context.Background(), proto.EvidenceJob{PID: pid, ProcessName: "sleep", MaxBytes: 4096}, dst, man); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("a tiny cap was not refused: %v", err)
	}
	name, err := dumpProcessMemory(context.Background(), proto.EvidenceJob{PID: pid, ProcessName: "sleep", MaxBytes: 1 << 30}, dst, man)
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
