//go:build linux

package agent

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

func memoryScanSupported() error { return nil }

func neverRead(string) string { return "" }

// maxPagemap is how many pages of one process are looked up. It covers
// 64 GB of address space; a process can map far more than it uses.
const maxPagemap = 16 << 20

// joinPages is the largest hole between used pages that is read along with
// them: one longer read is cheaper than two.
const joinPages = 16

type linuxMemory struct {
	pid int32
	mem *os.File
}

func openProcMemory(pid int32) (procMemory, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil, err
	}
	return &linuxMemory{pid: pid, mem: f}, nil
}

func (m *linuxMemory) Close() error { return m.mem.Close() }

func (m *linuxMemory) read(addr uint64, b []byte) bool {
	if addr > math.MaxInt64 {
		return false
	}
	n, err := m.mem.ReadAt(b, int64(addr))
	return n == len(b) && (err == nil || err == io.EOF)
}

// scanRegion decides whether a mapping is searched. What is on disk is for
// a scan of files, so unwritable mappings of files are left out, except of
// files that no longer exist or never did: that is where programs hide that
// were started from memory.
func scanRegion(r mapRegion) bool {
	if strings.HasPrefix(r.path, "/dev/") && !strings.HasPrefix(r.path, "/dev/shm/") && !strings.HasPrefix(r.path, "/dev/zero") {
		return false // reading a device's memory can have effects
	}
	if ok, _ := dumpRegion(r); ok {
		return true
	}
	return strings.HasPrefix(r.perms, "r") && strings.HasSuffix(r.path, " (deleted)")
}

// regions lists the used parts of the process's mappings. Pages that were
// never written have nothing in them, and reading them would make the
// kernel set them up. Pages in swap are left there: fetching them could
// slow down a machine that is short of memory already.
func (m *linuxMemory) regions(stop func() bool) (out []memRegion, partial bool, err error) {
	maps, err := readMaps(m.pid)
	if err != nil {
		return nil, false, err
	}
	pm, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", m.pid))
	if err != nil {
		pm = nil // then everything is read
	} else {
		defer pm.Close()
	}
	page := uint64(os.Getpagesize())
	left := uint64(maxPagemap)
	buf := make([]byte, 64<<10)
	for _, r := range maps {
		if !scanRegion(r) {
			continue
		}
		whole := memRegion{start: r.start, end: r.end, perms: r.perms, path: r.path}
		if pm == nil {
			out = append(out, whole)
			continue
		}
		if stop() {
			return out, true, nil
		}
		// used is the run of pages being put together.
		var used memRegion
		flush := func() {
			if used.end > used.start {
				out = append(out, used)
			}
			used = memRegion{}
		}
		for at := r.start; at < r.end; {
			n := min((r.end-at)/page, uint64(len(buf)/8), left)
			if n == 0 {
				partial = true
				break
			}
			got, _ := pm.ReadAt(buf[:n*8], int64(at/page*8))
			if uint64(got) < n*8 {
				flush()
				out = append(out, memRegion{start: at, end: r.end, perms: r.perms, path: r.path})
				break
			}
			for i := range n {
				e := binary.LittleEndian.Uint64(buf[i*8:])
				if e&(1<<62) != 0 {
					partial = true // in swap
				}
				if e&(1<<63) == 0 {
					continue
				}
				a := at + i*page
				if used.end == 0 || a-used.end > joinPages*page {
					flush()
					used = memRegion{start: a, perms: r.perms, path: r.path}
				}
				used.end = a + page
			}
			at += n * page
			left -= n
		}
		flush()
	}
	return out, partial, nil
}
