package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAptSystem puts stand-ins for the given commands on the PATH, on a
// system that dpkg installed, and returns the file each apt-get call is
// logged to. The scripts find it as $LOG.
func fakeAptSystem(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	for name, body := range scripts {
		script := "#!/bin/sh\necho \"" + name + " $*\" >>\"$LOG\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	status := filepath.Join(dir, "status")
	if err := os.WriteFile(status, []byte("Package: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := dpkgStatus
	dpkgStatus = status
	t.Cleanup(func() { dpkgStatus = old })
	t.Setenv("LOG", log)
	t.Setenv("PATH", dir)
	return log
}

func aptCalls(t *testing.T, log string) []string {
	t.Helper()
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func applyLinux(t *testing.T, names ...string) (patchApplyResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return applyPatchesLinux(ctx, nil, "", names, func(string, string, int) {})
}

// dpkg asks what to do with a configuration file somebody edited, and with
// nobody to answer it leaves the package half installed.
func TestAptKeepsEditedConfigurationFiles(t *testing.T) {
	for _, names := range [][]string{nil, {"demo"}} {
		log := fakeAptSystem(t, map[string]string{"apt-mark": "", "apt-cache": "", "apt-get": `case "$*" in
*install*|*upgrade*) ;; *) exit 0 ;; esac
case "$*" in *-d*) exit 0 ;; esac
case "$*" in *--force-confdef*--force-confold*) ;; *) echo "end of file on stdin at conffile prompt"; exit 100 ;; esac
case "$*" in *install*) ;; *) printf 'The following packages have been kept back:\n  other\n0 upgraded\n' ;; esac`})
		res, err := applyLinux(t, names...)
		if err != nil || len(res.Notes) != 0 {
			t.Errorf("names %v: %v, notes %q\n%s\ncalls: %q", names, err, res.Notes, res.Output, aptCalls(t, log))
		}
	}
}
