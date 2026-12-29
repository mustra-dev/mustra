//go:build linux

package agent

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Thread registers for a memory dump. Reading them needs the threads stopped,
// so it is done only when the operator asked for it, and for as short as it
// takes: the registers and the stacks in use are copied, and the process runs
// on while the rest of its memory is read. Registers and stacks then belong to
// one moment, which is what a debugger needs for a backtrace.
//
// The kernel lets a process go when the thread that holds it ends, however
// that comes about, so a stopped process cannot be left behind.

const (
	threadStopBudget = 2 * time.Second
	maxDumpThreads   = 4096
	maxStackCopy     = 256 << 10 // of one thread, from its stack pointer up
	maxStackCopies   = 64 << 20  // of all
	redZone          = 128       // below the stack pointer, still in use on x86-64
	regsetMax        = 4096
	ntPRStatus       = 1
	ntFPRegset       = 2
	ntAuxv           = 6
)

type threadState struct {
	tid      int
	signal   int // the signal it was about to take when it was stopped
	regs, fp []byte
}

type stackCopy struct {
	start uint64
	data  []byte
}

type stoppedProcess struct {
	threads []threadState
	stacks  []stackCopy // by address
	regions []mapRegion
	took    time.Duration
}

// readStopped stops a process, reads its threads and lets it go.
func readStopped(pid int32) (*stoppedProcess, error) {
	type result struct {
		p   *stoppedProcess
		err error
	}
	done := make(chan result, 1)
	var hold func()
	hold = func() {
		// Never unlocked: the thread ends with this function, and with it
		// its hold on the process.
		runtime.LockOSThread()
		if unix.Gettid() == os.Getpid() {
			// The program's first thread does not end. Keep it busy and use
			// another.
			again := make(chan struct{})
			go func() { hold(); close(again) }()
			<-again
			runtime.UnlockOSThread()
			return
		}
		p, err := stopAndRead(int(pid))
		done <- result{p, err}
	}
	go hold()
	r := <-done
	return r.p, r.err
}

func ptrace(request, tid int, addr, data uintptr) error {
	_, _, e := unix.Syscall6(unix.SYS_PTRACE, uintptr(request), uintptr(tid), addr, data, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func regset(tid int, kind uintptr) ([]byte, error) {
	buf := make([]byte, regsetMax)
	iov := unix.Iovec{Base: &buf[0]}
	iov.SetLen(len(buf))
	err := ptrace(unix.PTRACE_GETREGSET, tid, kind, uintptr(unsafe.Pointer(&iov)))
	runtime.KeepAlive(&iov)
	if err != nil {
		return nil, err
	}
	return buf[:min(uint64(iov.Len), regsetMax)], nil
}

func threadIDs(pid int) ([]int, error) {
	list, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range list {
		if tid, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, tid)
		}
	}
	return out, nil
}

// threadEnded: a process's first thread stays listed after it ended, as long
// as others run.
func threadEnded(pid, tid int) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/stat", pid, tid))
	if err != nil {
		return true
	}
	rest := bytes.TrimSpace(raw[bytes.LastIndexByte(raw, ')')+1:])
	return len(rest) == 0 || rest[0] == 'Z' || rest[0] == 'X'
}

func stopAndRead(pid int) (*stoppedProcess, error) {
	began := time.Now()
	deadline := began.Add(threadStopBudget)
	held := map[int]int{} // the threads stopped here, with the signal each is owed
	defer func() {
		for tid, sig := range held {
			_ = ptrace(unix.PTRACE_DETACH, tid, 0, uintptr(sig))
		}
	}()

	// A thread not stopped yet can start another, so until none is new.
	for round := 0; ; round++ {
		tids, err := threadIDs(pid)
		if err != nil {
			return nil, err
		}
		if len(tids) > maxDumpThreads {
			return nil, fmt.Errorf("it has more than %d threads", maxDumpThreads)
		}
		var fresh []int
		for _, tid := range tids {
			if _, ok := held[tid]; ok {
				continue
			}
			err := ptrace(unix.PTRACE_SEIZE, tid, 0, 0)
			if err == unix.ESRCH || err == unix.EPERM && threadEnded(pid, tid) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("the system does not allow stopping it (a debugger may be attached, or the ptrace policy forbids it): %w", err)
			}
			_ = ptrace(unix.PTRACE_INTERRUPT, tid, 0, 0)
			fresh = append(fresh, tid)
		}
		if len(fresh) == 0 {
			break
		}
		if round > 20 {
			return nil, errors.New("it starts threads faster than they can be stopped")
		}
		for _, tid := range fresh {
			sig, alive, err := waitStopped(tid, deadline)
			if err != nil {
				return nil, err
			}
			if alive {
				held[tid] = sig
			}
		}
	}
	if len(held) == 0 {
		return nil, errors.New("it ended")
	}

	out := &stoppedProcess{}
	var err error
	if out.regions, err = readMaps(int32(pid)); err != nil { // #nosec G115 -- came from an int32
		return nil, err
	}
	for tid, sig := range held {
		t := threadState{tid: tid, signal: sig}
		if t.regs, err = regset(tid, ntPRStatus); err != nil {
			return nil, fmt.Errorf("reading the registers of thread %d: %w", tid, err)
		}
		t.fp, _ = regset(tid, ntFPRegset)
		out.threads = append(out.threads, t)
	}
	// Debuggers take the first thread for the one of interest.
	slices.SortFunc(out.threads, func(a, b threadState) int {
		return cmp.Or(cmp.Compare(b2i(a.tid != pid), b2i(b.tid != pid)), cmp.Compare(a.tid, b.tid))
	})
	out.copyStacks(pid)
	out.took = time.Since(began)
	return out, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// waitStopped waits until a thread has stopped. sig is a signal it was just
// being given, which it must still get when it is let go.
func waitStopped(tid int, deadline time.Time) (sig int, alive bool, err error) {
	for pause := 20 * time.Microsecond; ; pause = min(pause*2, 5*time.Millisecond) {
		var ws unix.WaitStatus
		got, err := unix.Wait4(tid, &ws, unix.WNOHANG|unix.WALL, nil)
		switch {
		case err == unix.EINTR:
			continue
		case err == unix.ECHILD || got == tid && (ws.Exited() || ws.Signaled()):
			return 0, false, nil
		case err != nil:
			return 0, false, err
		case got == tid && ws.Stopped():
			if int(ws)>>16 != 0 { // stopped by the request, or already before it
				return 0, true, nil
			}
			return int(ws.StopSignal()), true, nil
		}
		if time.Now().After(deadline) {
			return 0, false, errors.New("one of its threads did not stop in time (it is waiting inside the system)")
		}
		time.Sleep(pause)
	}
}

// stackPointer is in the general registers as the kernel lays them out.
func stackPointer(regs []byte) (uint64, bool) {
	at := 0
	switch runtime.GOARCH {
	case "amd64":
		at = 19 * 8
	case "arm64":
		at = 31 * 8
	case "riscv64":
		at = 2 * 8
	case "ppc64le":
		at = 1 * 8
	case "loong64":
		at = 3 * 8
	default:
		return 0, false
	}
	if len(regs) < at+8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(regs[at:]), true
}

func (p *stoppedProcess) copyStacks(pid int) {
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return
	}
	defer mem.Close()
	left := maxStackCopies
	for _, t := range p.threads {
		sp, ok := stackPointer(t.regs)
		if !ok {
			continue
		}
		i := slices.IndexFunc(p.regions, func(r mapRegion) bool { return sp >= r.start && sp < r.end })
		if i < 0 {
			continue
		}
		r := p.regions[i]
		start := max(r.start, sp-min(sp, redZone))
		size := min(r.end-start, maxStackCopy)
		if size > uint64(left) { // #nosec G115 -- never negative
			break
		}
		data := make([]byte, size)
		n, _ := mem.ReadAt(data, int64(start)) // #nosec G115 -- readMaps keeps addresses in range
		if n > 0 {
			p.stacks = append(p.stacks, stackCopy{start, data[:n]})
			left -= n
		}
	}
	slices.SortFunc(p.stacks, func(a, b stackCopy) int { return cmp.Compare(a.start, b.start) })
}

// overlay puts the copied stacks over memory read later, which starts at at.
func (p *stoppedProcess) overlay(at uint64, chunk []byte) {
	if p == nil {
		return
	}
	end := at + uint64(len(chunk))
	for _, s := range p.stacks {
		if s.start >= end {
			return
		}
		if s.start+uint64(len(s.data)) <= at {
			continue
		}
		if s.start >= at {
			copy(chunk[s.start-at:], s.data)
		} else {
			copy(chunk, s.data[at-s.start:])
		}
	}
}

// notes are the ELF notes a debugger reads threads from: struct elf_prstatus
// and the floating-point registers of each, and what the process was started
// with, by which it finds the program's libraries.
func (p *stoppedProcess) notes(pid int32) []byte {
	if p == nil {
		return nil
	}
	le := binary.LittleEndian
	ids := processIDs(pid)
	var out []byte
	for i, t := range p.threads {
		st := make([]byte, 112, 112+len(t.regs)+8)
		le.PutUint32(st[0:], uint32(t.signal))  // #nosec G115 -- a signal number
		le.PutUint16(st[12:], uint16(t.signal)) // #nosec G115 -- a signal number
		le.PutUint32(st[32:], uint32(t.tid))    // #nosec G115 -- a thread's id
		for j, id := range ids {
			le.PutUint32(st[36+4*j:], id)
		}
		st = append(st, t.regs...)
		st = append(st, byte(b2i(len(t.fp) > 0)), 0, 0, 0, 0, 0, 0, 0)
		out = append(out, elfNote(ntPRStatus, st)...)
		if len(t.fp) > 0 {
			out = append(out, elfNote(ntFPRegset, t.fp)...)
		}
		if i == 0 {
			if auxv, err := os.ReadFile(fmt.Sprintf("/proc/%d/auxv", pid)); err == nil && len(auxv) > 0 && len(auxv) <= regsetMax {
				out = append(out, elfNote(ntAuxv, auxv)...)
			}
		}
	}
	return out
}

// processIDs are the parent, process group and session of a process.
func processIDs(pid int32) (ids [3]uint32) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ids
	}
	// The name before them can hold anything, brackets too.
	i := bytes.LastIndexByte(raw, ')')
	if i < 0 {
		return ids
	}
	var state string
	_, _ = fmt.Sscan(string(raw[i+1:]), &state, &ids[0], &ids[1], &ids[2])
	return ids
}

func elfNote(kind uint32, desc []byte) []byte {
	le := binary.LittleEndian
	n := le.AppendUint32(nil, 5) // "CORE\0"
	n = le.AppendUint32(n, uint32(len(desc)))
	n = le.AppendUint32(n, kind)
	n = append(n, "CORE\x00\x00\x00\x00"...)
	n = append(n, desc...)
	for len(n)%4 != 0 {
		n = append(n, 0)
	}
	return n
}
