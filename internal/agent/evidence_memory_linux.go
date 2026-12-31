//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Linux process memory, as an ELF core file.
//
// The agent reads /proc/<pid>/maps for the layout and /proc/<pid>/mem for
// the bytes, and writes them as an ET_CORE file: one PT_LOAD segment per
// dumped region and a PT_NOTE carrying NT_FILE, the map of file-backed
// regions gdb and other tools use to line memory up with binaries. Unless
// the operator asks for thread registers (evidence_threads_linux.go) it does
// not stop or ptrace the process, so the dump is not a single instant and
// carries none (no NT_PRSTATUS): it is the process's memory, for strings,
// YARA and carving, not a debugger snapshot.
//
// Like the kernel's default coredump_filter, it leaves out read-only
// file-backed mappings that still are what is on disk (libraries and the
// executable's code): they are listed in the manifest with their paths. One
// with pages the process changed is dumped: the linker's tables, by which a
// debugger finds the libraries, and code that was patched in memory.
// Anonymous, writable, heap and stack regions are dumped. A page
// the kernel will not read is zero-filled and counted, so offsets stay
// right.

const (
	ptLoad  = 1
	ptNote  = 4
	ntFile  = 0x46494c45
	pfX     = 1
	pfW     = 2
	pfR     = 4
	ehSize  = 64
	phSize  = 56
	etCore  = 4
	readBuf = 1 << 20
)

func memoryDumpSupported() error {
	if elfMachine() == 0 {
		return fmt.Errorf("memory dumps are not supported on linux/%s", runtime.GOARCH)
	}
	return nil
}

func elfMachine() uint16 {
	switch runtime.GOARCH {
	case "amd64":
		return 62
	case "arm64":
		return 183
	case "riscv64":
		return 243
	case "ppc64le":
		return 21
	case "loong64":
		return 258
	}
	return 0
}

type mapRegion struct {
	start, end, fileOff uint64
	perms, path         string
	inode               string
	changed             bool // some of a file's pages are the process's own copy
}

func readMaps(pid int32) ([]mapRegion, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	var out []mapRegion
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 {
			continue
		}
		lo, hi, ok := strings.Cut(f[0], "-")
		if !ok {
			continue
		}
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		off, err3 := strconv.ParseUint(f[2], 16, 64)
		if err1 != nil || err2 != nil || err3 != nil || end <= start {
			continue
		}
		// Reads take an int64 offset; the kernel's vsyscall page sits
		// above that and is never readable through /proc/<pid>/mem.
		if start > math.MaxInt64 || end > math.MaxInt64 {
			continue
		}
		r := mapRegion{start: start, end: end, fileOff: off, perms: f[1], inode: f[4]}
		if len(f) >= 6 {
			r.path = strings.Join(f[5:], " ")
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// markChanged finds the file-backed regions whose pages the process has
// changed, which /proc/<pid>/maps does not tell. Without it they pass for
// unchanged.
func markChanged(pid int32, regions []mapRegion) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/smaps", pid))
	if err != nil {
		return
	}
	defer f.Close()
	at := map[string]int{}
	for i, r := range regions {
		if r.inode != "0" {
			at[fmt.Sprintf("%x-%x", r.start, r.end)] = i
		}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	current := -1
	for sc.Scan() {
		key, rest, _ := strings.Cut(sc.Text(), " ")
		if !strings.HasSuffix(key, ":") { // the line that starts a region
			lo, hi, _ := strings.Cut(key, "-")
			current = -1
			if i, ok := at[strings.TrimLeft(lo, "0")+"-"+strings.TrimLeft(hi, "0")]; ok {
				current = i
			}
		} else if key == "Anonymous:" && current >= 0 && strings.TrimSpace(rest) != "0 kB" {
			regions[current].changed = true
		}
	}
}

// dumpRegion decides whether a region goes into the core, and why not.
func dumpRegion(r mapRegion) (bool, string) {
	if len(r.perms) < 2 || r.perms[0] != 'r' {
		return false, "not readable"
	}
	switch r.path {
	case "[vvar]", "[vsyscall]", "[vvar_vclock]":
		return false, "kernel page"
	}
	fileBacked := r.inode != "0" && r.path != "" && !strings.HasPrefix(r.path, "[")
	if fileBacked && r.perms[1] != 'w' && !r.changed {
		return false, "read-only file mapping (on disk)"
	}
	return true, ""
}

func dumpProcessMemory(ctx context.Context, job proto.EvidenceJob, dst string, man *proto.EvidenceManifest) (string, error) {
	pid, maxBytes := job.PID, job.MaxBytes
	if err := memoryDumpSupported(); err != nil {
		return "", err
	}
	p, err := confirmProcess(pid, job.ProcessName)
	if err != nil {
		return "", err
	}
	info := describeEvidenceProcess(p)
	var stopped *stoppedProcess
	var whyNot error
	if job.Registers {
		stopped, whyNot = readStopped(pid)
	}
	var regions []mapRegion
	if stopped != nil {
		regions = stopped.regions
	} else if regions, err = readMaps(pid); err != nil {
		return "", fmt.Errorf("reading the memory map of pid %d: %w", pid, err)
	}
	markChanged(pid, regions)
	var dumped []mapRegion
	var total uint64
	for _, r := range regions {
		ok, _ := dumpRegion(r)
		if ok {
			dumped = append(dumped, r)
			total += r.end - r.start
		}
	}
	if len(dumped) == 0 {
		return "", fmt.Errorf("pid %d has no memory that can be dumped", pid)
	}
	page := uint64(os.Getpagesize())
	note := append(stopped.notes(pid), buildNTFile(regions, page)...)
	headers := uint64(ehSize + phSize*(len(dumped)+1))
	noteOff := headers
	dataOff := alignUp(noteOff+uint64(len(note)), page)
	if int64(dataOff+total) > maxBytes {
		return "", fmt.Errorf("pid %d has %d bytes of memory to dump, more than the %d-byte cap; raise the cap to collect it",
			pid, dataOff+total, maxBytes)
	}
	if err := evidenceRoom(dst, int64(dataOff+total)); err != nil {
		return "", err
	}

	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return "", fmt.Errorf("opening the memory of pid %d (the agent needs root and a ptrace policy that allows it): %w", pid, err)
	}
	defer mem.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer out.Close()

	le := binary.LittleEndian
	hdr := make([]byte, headers)
	copy(hdr, []byte{0x7f, 'E', 'L', 'F', 2 /* 64-bit */, 1 /* little-endian */, 1 /* version */, 0 /* SysV */})
	le.PutUint16(hdr[16:], etCore)
	le.PutUint16(hdr[18:], elfMachine())
	le.PutUint32(hdr[20:], 1)
	le.PutUint64(hdr[32:], ehSize) // e_phoff
	le.PutUint16(hdr[52:], ehSize)
	le.PutUint16(hdr[54:], phSize)
	le.PutUint16(hdr[56:], uint16(len(dumped)+1))
	ph := hdr[ehSize:]
	le.PutUint32(ph[0:], ptNote)
	le.PutUint64(ph[8:], noteOff)
	le.PutUint64(ph[32:], uint64(len(note)))
	le.PutUint64(ph[48:], 4)
	off := dataOff
	for i, r := range dumped {
		e := ph[phSize*(i+1):]
		size := r.end - r.start
		var flags uint32
		if r.perms[0] == 'r' {
			flags |= pfR
		}
		if r.perms[1] == 'w' {
			flags |= pfW
		}
		if len(r.perms) > 2 && r.perms[2] == 'x' {
			flags |= pfX
		}
		le.PutUint32(e[0:], ptLoad)
		le.PutUint32(e[4:], flags)
		le.PutUint64(e[8:], off)
		le.PutUint64(e[16:], r.start)
		le.PutUint64(e[32:], size)
		le.PutUint64(e[40:], size)
		le.PutUint64(e[48:], page)
		off += size
	}
	if _, err := out.Write(hdr); err != nil {
		return "", err
	}
	if _, err := out.Write(note); err != nil {
		return "", err
	}
	if _, err := out.Seek(int64(dataOff), 0); err != nil {
		return "", err
	}

	unreadable := map[uint64]int{}
	buf := make([]byte, readBuf)
	for _, r := range dumped {
		for at := r.start; at < r.end; {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			n := min(uint64(len(buf)), r.end-at)
			chunk := buf[:n]
			if _, err := mem.ReadAt(chunk, int64(at)); err != nil {
				// Page by page, so one bad page costs a page.
				for p := uint64(0); p < n; p += page {
					pg := chunk[p:min(p+page, n)]
					if _, err := mem.ReadAt(pg, int64(at+p)); err != nil {
						clear(pg)
						unreadable[r.start]++
					}
				}
			}
			stopped.overlay(at, chunk)
			if _, err := out.Write(chunk); err != nil {
				return "", err
			}
			at += n
		}
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	if !sameProcess(pid, info.CreateTime) {
		return "", errors.New("the process exited while its memory was read, so the dump is not one process's memory")
	}

	man.Format = "elf-core"
	man.Process = info
	for _, r := range regions {
		ok, why := dumpRegion(r)
		er := proto.EvidenceRegion{Start: fmt.Sprintf("%#x", r.start), End: fmt.Sprintf("%#x", r.end),
			Perms: r.perms, Path: r.path, Dumped: ok, UnreadablePages: unreadable[r.start]}
		man.Regions = append(man.Regions, er)
		if !ok && why != "read-only file mapping (on disk)" && r.path != "" {
			man.Notes = appendOnce(man.Notes, r.path+": "+why)
		}
	}
	switch {
	case stopped != nil:
		man.Notes = append(man.Notes, fmt.Sprintf("ELF core with the registers of %d thread(s). The process was stopped for %s while they and the stacks in use were read; the rest of its memory was read while it ran.",
			len(stopped.threads), stopped.took.Round(100*time.Microsecond)))
	case whyNot != nil:
		man.Notes = append(man.Notes, "ELF core without thread registers, which were asked for: "+whyNot.Error()+".")
	default:
		man.Notes = append(man.Notes, "ELF core without thread registers: the process was not stopped while it was read.")
	}
	return fmt.Sprintf("%s-%d.core", safeArtifactName(info.Name), pid), nil
}

func appendOnce(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

func alignUp(v, a uint64) uint64 { return (v + a - 1) / a * a }

// buildNTFile is the NT_FILE note: every file-backed mapping, dumped or
// not, so a reader can find the binaries the memory belongs to.
func buildNTFile(regions []mapRegion, page uint64) []byte {
	var files []mapRegion
	for _, r := range regions {
		if r.inode != "0" && r.path != "" && !strings.HasPrefix(r.path, "[") {
			files = append(files, r)
		}
	}
	le := binary.LittleEndian
	var desc bytes.Buffer
	w8 := func(v uint64) { var b [8]byte; le.PutUint64(b[:], v); desc.Write(b[:]) }
	w8(uint64(len(files)))
	w8(page)
	for _, r := range files {
		w8(r.start)
		w8(r.end)
		w8(r.fileOff / page)
	}
	for _, r := range files {
		desc.WriteString(r.path)
		desc.WriteByte(0)
	}
	return elfNote(ntFile, desc.Bytes())
}
