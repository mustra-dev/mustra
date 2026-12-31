package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A file the agent may not read is not an absent one: macOS keeps folders
// from a daemon without Full Disk Access, and network shares refuse root.
// Read as absent, "not f:…" passed, and Enforce repaired what was in order.
func TestAFileThatCannotBeReadIsNotAnAbsentOne(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs an account that file permissions apply to")
	}
	dir := t.TempDir()
	closed := filepath.Join(dir, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(closed, "app.conf")
	secret := filepath.Join(dir, "secret.conf")
	for _, p := range []string{inside, secret} {
		if err := os.WriteFile(p, []byte("Enabled yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "gone")

	for rule, want := range map[string]string{
		"f:" + inside:                           "unknown",
		"not f:" + inside:                       "unknown",
		"f:" + secret + " -> r:^Enabled yes":    "unknown",
		"not f:" + secret + " -> r:^Enabled no": "unknown",
		"d:" + filepath.Join(closed, "conf.d"):  "unknown",
		"f:" + inside + "," + gone:              "unknown",
		"f:" + secret:                           "pass", // it exists, which is all this asks
		"f:" + gone:                             "fail",
		"not f:" + gone:                         "pass",
		"not f:" + gone + " -> r:x":             "pass",
		"f:" + filepath.Join(secret, "below"):   "fail",
		"not d:" + filepath.Join(dir, "gone.d"): "pass",
	} {
		got := evaluateCheck(context.Background(), proto.ComplianceCheck{ID: "x", Rules: []string{rule}})
		if got.State != want {
			t.Errorf("%s: %s (%s), want %s", strings.ReplaceAll(rule, dir, ""), got.State, got.Detail, want)
		}
		if want == "unknown" && !strings.Contains(got.Detail, "may not read") {
			t.Errorf("%s: the detail does not say why: %q", strings.ReplaceAll(rule, dir, ""), got.Detail)
		}
	}
	res := enforceSetting(context.Background(), proto.EnforceSetting{ID: "s", Enforce: true, Rules: []string{"f:" + inside},
		RemediateLinux: "touch " + dir + "/ran", RemediateDarwin: "touch " + dir + "/ran"})
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil || res.State != "unknown" {
		t.Errorf("Enforce acted on a file it could not read: %+v", res)
	}
}
