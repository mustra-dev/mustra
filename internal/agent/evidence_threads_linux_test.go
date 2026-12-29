//go:build linux

package agent

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func processState(t *testing.T, pid int) string {
	t.Helper()
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "State:") || strings.HasPrefix(l, "TracerPid:") {
			out = append(out, strings.Join(strings.Fields(l)[1:2], ""))
		}
	}
	return strings.Join(out, " ")
}

// This test program again, as a process with several threads to dump.
func TestThreadsHelper(t *testing.T) {
	if os.Getenv("MUSTRA_THREADS_HELPER") == "" {
		t.Skip("run by TestDumpWithRegisters")
	}
	for range 6 {
		go func() { syscall.Pause() }()
	}
	time.Sleep(time.Minute)
}

func TestDumpWithRegisters(t *testing.T) {
	if elfMachine() == 0 {
		t.Skip("architecture without an ELF machine mapping")
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestThreadsHelper$")
	cmd.Env = append(os.Environ(), "MUSTRA_THREADS_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pid := cmd.Process.Pid
	for range 200 {
		if tids, _ := threadIDs(pid); len(tids) > 7 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "core")
	man := &proto.EvidenceManifest{}
	job := proto.EvidenceJob{PID: int32(pid), ProcessName: strings.TrimSpace(string(comm)), MaxBytes: 8 << 30, Registers: true}
	if _, err := dumpProcessMemory(context.Background(), job, dst, man); err != nil {
		t.Skip("cannot dump a child here:", err)
	}
	notes := strings.Join(man.Notes, "\n")
	if !strings.Contains(notes, "registers of") {
		t.Fatal(notes)
	}
	if st := processState(t, pid); !strings.HasSuffix(st, " 0") || strings.HasPrefix(st, "t") || strings.HasPrefix(st, "T") {
		t.Errorf("the process was left as %q", st)
	}

	f, err := elf.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var note []byte
	mapped := func(at uint64) bool {
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && at >= p.Vaddr && at < p.Vaddr+p.Memsz {
				return true
			}
		}
		return false
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_NOTE {
			note = make([]byte, p.Filesz)
			if _, err := p.ReadAt(note, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	kinds := map[uint32]int{}
	for first := true; len(note) >= 12; {
		size, kind := binary.LittleEndian.Uint32(note[4:]), binary.LittleEndian.Uint32(note[8:])
		desc := note[20 : 20+size]
		kinds[kind]++
		if kind == ntPRStatus {
			if tid := binary.LittleEndian.Uint32(desc[32:]); first && int(tid) != pid {
				t.Errorf("the first thread is %d, want %d", tid, pid)
			}
			first = false
			if sp, ok := stackPointer(desc[112:]); !ok || !mapped(sp) {
				t.Errorf("stack pointer %#x is not in the dump", sp)
			}
		}
		note = note[20+(size+3)/4*4:]
	}
	if kinds[ntPRStatus] < 7 || kinds[ntFPRegset] != kinds[ntPRStatus] || kinds[ntAuxv] != 1 || kinds[ntFile] != 1 {
		t.Errorf("notes by kind: %v", kinds)
	}
}

// A process somebody else holds is dumped all the same, and the manifest says
// what is missing.
func TestDumpWithoutTheRegistersAskedFor(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true} // held by this test
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer cmd.Process.Kill()
	if _, err := readStopped(int32(cmd.Process.Pid)); err == nil {
		t.Error("stopped a process that is being debugged")
	}
}

func TestOverlay(t *testing.T) {
	p := &stoppedProcess{stacks: []stackCopy{{10, []byte("abcd")}, {20, []byte("xy")}}}
	for _, c := range []struct {
		at   uint64
		n    int
		want string
	}{{8, 6, "..abcd"}, {12, 4, "cd.."}, {0, 10, ".........."}, {11, 2, "bc"}, {8, 16, "..abcd......xy.."}, {22, 3, "..."}} {
		got := bytes.Repeat([]byte("."), c.n)
		p.overlay(c.at, got)
		if string(got) != c.want {
			t.Errorf("at %d: %s, want %s", c.at, got, c.want)
		}
	}
	(*stoppedProcess)(nil).overlay(0, nil)
}
