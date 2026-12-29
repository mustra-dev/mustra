//go:build linux

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/mustra-dev/mustra/internal/proto"
)

// yaraMemMarker is put together at run time, so that it is in no file and
// in the helper only where the helper puts it.
func yaraMemMarker(what string) string {
	return strings.Join([]string{"MUSTRA", "YARA", "MEMORY", what}, "-")
}

// TestYaraMemHelper is not a test: it is the process the tests below scan.
func TestYaraMemHelper(t *testing.T) {
	file := os.Getenv("MUSTRA_YARAMEM_HELPER")
	if file == "" {
		t.Skip("only as the helper of the memory scan tests")
	}
	// Large and almost unused, as programs' memory is. The marker lies
	// across two pages, in the middle of it.
	const size = 512 << 20
	big, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		t.Fatal(err)
	}
	at := size/2 - 5
	copy(big[at:], "MUSTRA")
	copy(big[at+6:], "-YARA-MEMORY-heap")
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := syscall.Mmap(int(f.Fd()), 0, 4096, syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("ready %#x %d\n", uintptr(unsafe.Pointer(&big[at])), mapped[0])
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

// startYaraMemHelper runs the helper under a name of its own and returns the
// name, its PID and where its marker is.
func startYaraMemHelper(t *testing.T) (name string, pid int32, addr string) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "mapped")
	if err := os.WriteFile(file, []byte(yaraMemMarker("file")+strings.Repeat(" ", 4096)), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name = fmt.Sprintf("ymh%d", os.Getpid())
	link := filepath.Join(dir, name)
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(link, "-test.run=^TestYaraMemHelper$")
	cmd.Env = append(os.Environ(), "MUSTRA_YARAMEM_HELPER="+file)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "ready ") {
		t.Fatalf("the helper said %q: %v", line, err)
	}
	return name, int32(cmd.Process.Pid), strings.Fields(line)[1]
}

func yaraMemJob(t *testing.T, names ...string) (proto.YaraScanJob, []compiledYaraRule) {
	t.Helper()
	rule := func(id, name, marker, cond string) proto.YaraRuleSpec {
		return proto.YaraRuleSpec{ID: id, Name: name, Source: `rule ` + name + ` { strings: $` + marker + ` = "` +
			yaraMemMarker(marker) + `" condition: ` + cond + ` }`}
	}
	job := proto.YaraScanJob{ScanID: "m1", Memory: &proto.YaraMemoryTarget{Processes: names}, Rules: []proto.YaraRuleSpec{
		rule("r1", "used", "heap", "$heap"), rule("r2", "ondisk", "file", "$file"), rule("r3", "size", "heap", "$heap and filesize > 0"),
		{ID: "r4", Name: "headers", Source: `import "elf" rule headers { condition: elf.type == elf.ET_EXEC }`}}}
	rules, err := compileYaraJob(job)
	if err != nil {
		t.Fatal(err)
	}
	return job, rules
}

func TestScanYaraMemory(t *testing.T) {
	name, pid, addr := startYaraMemHelper(t)
	job, rules := yaraMemJob(t, strings.ToUpper(name[:3])+"*"+name[3:])
	var rep proto.YaraScanReport
	start := time.Now()
	scanYaraMemory(context.Background(), job, rules, &rep)
	if rep.ProcessesScanned != 1 || rep.Truncated || rep.Error != "" {
		t.Fatalf("report: %+v", rep)
	}
	if rep.BytesScanned > 200<<20 {
		t.Errorf("read %d bytes in %s: pages never used were read as well", rep.BytesScanned, time.Since(start))
	}
	if len(rep.ProcessMatches) != 1 {
		t.Fatalf("matches: %+v", rep.ProcessMatches)
	}
	m := rep.ProcessMatches[0]
	if m.RuleID != "r1" || m.PID != pid || m.Name != name || m.StartedAt == "" || len(m.Strings) != 1 {
		t.Errorf("match: %+v", m)
	} else if h := m.Strings[0]; h.Address != addr || h.ID != "$heap" || !strings.HasPrefix(h.Perms, "rw") || !strings.Contains(h.Region, "-0x") {
		t.Errorf("the marker is at %s, reported as %+v", addr, h)
	}
	if len(rep.NotEvaluated) != 1 || rep.NotEvaluated[0].RuleID != "r4" {
		t.Errorf("not evaluated: %+v", rep.NotEvaluated)
	}
	// Where, never what.
	if raw, _ := json.Marshal(rep); strings.Contains(string(raw), "MUSTRA-YARA") {
		t.Errorf("the report carries memory contents: %s", raw)
	}
}

func TestScanYaraMemoryStopsAndSkips(t *testing.T) {
	name, pid, _ := startYaraMemHelper(t)
	job, rules := yaraMemJob(t, name)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var rep proto.YaraScanReport
	scanYaraMemory(ctx, job, rules, &rep)
	if !rep.Cancelled || rep.ProcessesScanned != 0 {
		t.Errorf("cancelled before it began: %+v", rep)
	}

	// The agent itself, which holds the rules.
	rep = proto.YaraScanReport{}
	lim := yaraLimitsFor(job)
	lim.interrupted = func() bool { return false }
	buf := make([]byte, yaraMemLead+yaraMemWindow+yaraMemOverlap)
	if why := scanYaraProcess(int32(os.Getpid()), nil, lim, rules, buf, &rep); why != skipSelf {
		t.Errorf("the scanning process itself: %q", why)
	}
	// The total limit cuts a process short, and says so.
	rep = proto.YaraScanReport{BytesScanned: yaraMemTotal - 4096}
	if why := scanYaraProcess(pid, nil, lim, rules, buf, &rep); why != "" || rep.BytesScanned != yaraMemTotal || rep.ProcessesPartial != 1 {
		t.Errorf("over the total: %q %+v", why, rep)
	}
	if _, err := os.Stat("/proc/2/maps"); err == nil && os.Getuid() == 0 {
		if why := scanYaraProcess(2, nil, lim, rules, buf, &rep); why != skipKernel {
			t.Logf("process 2: %q", why) // a container has no kernel threads
		}
	}
	if f, err := os.Open("/proc/1/mem"); errors.Is(err, os.ErrPermission) {
		if why := scanYaraProcess(1, nil, lim, rules, buf, &rep); why != skipProtected {
			t.Errorf("a process of another user: %q", why)
		}
	} else if err == nil {
		f.Close()
	}
}

func TestScanRegionChoices(t *testing.T) {
	for _, c := range []struct {
		r    mapRegion
		want bool
	}{
		{mapRegion{perms: "rw-p"}, true},
		{mapRegion{perms: "rwxp", path: "[heap]"}, true},
		{mapRegion{perms: "r-xp", path: "/usr/bin/x", inode: "5"}, false},
		{mapRegion{perms: "r-xp", path: "/tmp/x (deleted)", inode: "5"}, true},
		{mapRegion{perms: "r-xp", path: "/memfd:x (deleted)", inode: "5"}, true},
		{mapRegion{perms: "rw-s", path: "/dev/dri/card0", inode: "5"}, false},
		{mapRegion{perms: "---p"}, false},
	} {
		if got := scanRegion(c.r); got != c.want {
			t.Errorf("%+v: %v", c.r, got)
		}
	}
}
