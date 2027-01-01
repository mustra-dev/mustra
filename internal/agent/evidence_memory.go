package agent

import (
	"fmt"
	"os"
	"strings"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/mustra-dev/mustra/internal/cmdsecret"
	"github.com/mustra-dev/mustra/internal/proto"
)

// confirmProcess is the PID-reuse guard for a memory dump, the same one
// kill_process applies (live_response.go): a PID means something only at
// the moment it was observed, so the operator's idea of the process name
// travels with it and a mismatch is refused. Dumping the memory of
// whatever now holds a recycled PID would be collecting somebody else's
// secrets as evidence.
func confirmProcess(pid int32, expectedName string) (*process.Process, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("refusing to dump pid %d", pid)
	}
	if int(pid) == os.Getpid() {
		return nil, fmt.Errorf("refusing to dump the mustra agent itself")
	}
	if strings.TrimSpace(expectedName) == "" {
		return nil, fmt.Errorf("refusing to dump pid %d without the expected process name", pid)
	}
	p, err := process.NewProcess(pid)
	if err != nil {
		return nil, fmt.Errorf("no process with pid %d is running (it may have already exited)", pid)
	}
	name, err := p.Name()
	if err != nil {
		return nil, fmt.Errorf("could not read pid %d to confirm what it is: %w", pid, err)
	}
	if !strings.EqualFold(name, strings.TrimSpace(expectedName)) {
		return nil, fmt.Errorf("pid %d is now %q, not %q — the pid was reused, so nothing was collected",
			pid, name, expectedName)
	}
	return p, nil
}

// describeEvidenceProcess fills in what the manifest says about the dumped process.
func describeEvidenceProcess(p *process.Process) *proto.EvidenceProcess {
	out := &proto.EvidenceProcess{PID: p.Pid}
	out.Name, _ = p.Name()
	out.Exe, _ = p.Exe()
	cmdline, _ := p.Cmdline()
	out.Cmdline = cmdsecret.Redact(cmdline)
	out.Username, _ = p.Username()
	out.CreateTime, _ = p.CreateTime()
	return out
}

// sameProcess reports whether pid still names the process that was
// confirmed: the same start time. Checked after a dump, so a process that
// exited and whose PID was reused while it was read is not passed off as
// one process's memory.
func sameProcess(pid int32, created int64) bool {
	p, err := process.NewProcess(pid)
	if err != nil {
		return false
	}
	c, err := p.CreateTime()
	return err == nil && c == created
}
