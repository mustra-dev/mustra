package agent

import (
	"context"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// FreeBSD was asked for the files and tools of Linux, and its bundle had no
// connections, no crontabs, no sudoers and no services.
func TestTriageOfFreeBSDIsItsOwn(t *testing.T) {
	spec := triageFor("freebsd", 3)
	var tools []string
	for _, c := range spec.Commands {
		tools = append(tools, c.Args[0])
	}
	for _, want := range []string{"service", "sockstat", "last", "kldstat"} {
		if !slices.Contains(tools, want) {
			t.Errorf("no %s in %q", want, tools)
		}
	}
	for _, linux := range []string{"systemctl", "journalctl", "ss", "lsmod", "findmnt"} {
		if slices.Contains(tools, linux) {
			t.Errorf("%s is no tool of FreeBSD", linux)
		}
	}
	for _, want := range []string{"/etc/rc.conf", "/var/cron/tabs/*", "/usr/local/etc/sudoers", "/usr/local/etc/rc.d/*", "/root/.ssh/authorized_keys"} {
		if !slices.Contains(spec.Files, want) {
			t.Errorf("no %s", want)
		}
	}
}

func TestIntegrityWatchesFreeBSDsOwnFiles(t *testing.T) {
	paths := integrityPathsOn("freebsd")
	for _, want := range append([]string{"/etc/passwd", "/etc/crontab"}, proto.FreeBSDIntegrityPaths...) {
		if !slices.Contains(paths, want) {
			t.Errorf("no %s in %q", want, paths)
		}
	}
	if slices.Contains(integrityPathsOn("linux"), "/etc/master.passwd") || !slices.Contains(integrityPathsOn("linux"), "/etc/shadow") {
		t.Errorf("linux: %q", integrityPathsOn("linux"))
	}
}

// Alpine has neither ss nor findmnt, but does have netstat and mount.
func TestTriageUsesTheToolThatIsThere(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs sh")
	}
	dir := t.TempDir()
	man := &proto.EvidenceManifest{}
	z, err := newEvidenceZip(filepath.Join(dir, "out.zip"), man, 1<<20, 10)
	if err != nil {
		t.Fatal(err)
	}
	other := []string{"sh", "-c", "echo other"}
	runTriageCommand(context.Background(), z, dir, 0, triageCommand{Name: "a", Args: []string{"mustra-no-such-tool"}, Else: other})
	runTriageCommand(context.Background(), z, dir, 1, triageCommand{Name: "b", Args: []string{"sh", "-c", "echo first"}, Else: other})
	runTriageCommand(context.Background(), z, dir, 2, triageCommand{Name: "c", Args: []string{"mustra-no-such-tool"}, Else: []string{"mustra-nor-this"}})
	if err := z.close(); err != nil {
		t.Fatal(err)
	}
	got := readZip(t, filepath.Join(dir, "out.zip"))
	if a, b := string(got["commands/a.txt"]), string(got["commands/b.txt"]); a != "other\n" || b != "first\n" {
		t.Errorf("a %q, b %q", a, b)
	}
	if len(man.Skipped) != 1 || !strings.Contains(man.Skipped[0].Reason, "not available") {
		t.Errorf("skipped: %+v", man.Skipped)
	}
}
