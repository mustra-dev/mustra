package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/deploylog"
	"github.com/mustra-dev/mustra/internal/proto"
)

func deployLogText(t *testing.T, r *deployRunner) string {
	t.Helper()
	got := ""
	if err := deploylog.Walk(t.Context(), filepath.Join(filepath.Dir(r.a.cfg.DataDir), "logs"), r.st.Job.ID, func(ev proto.DeployEvent) error {
		got += ev.Message + "\n"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

// A check's rows are logged as JSON, where a secret is written differently.
func TestASecretInsideJSONIsRedacted(t *testing.T) {
	r := deployTestRunner(t)
	r.secrets = []string{`k&y"1\<2`}
	r.event("app", "", "check", "running", `sensor x: rows=[{"out":"k\u0026y\"1\\\u003c2"},{"out":"k&y\"1\\<2"}]`)
	if got := deployLogText(t, r); got != `sensor x: rows=[{"out":"[redacted]"},{"out":"[redacted]"}]`+"\n" {
		t.Errorf("log: %s", got)
	}
}

// Whatever their order, one secret that begins another leaves nothing of it.
func TestASecretThatBeginsAnotherIsRedactedWhole(t *testing.T) {
	r := deployTestRunner(t)
	r.secrets = []string{"made-up", "", "made-up-and-longer"}
	r.event("app", "", "action", "running", "a=made-up b=made-up-and-longer")
	if got := deployLogText(t, r); got != "a=[redacted] b=[redacted]\n" {
		t.Errorf("log: %s", got)
	}
}

// An installer log is logged in pieces, and a line of a key can lie across two.
func TestALineOfASecretAcrossTwoPiecesIsRedacted(t *testing.T) {
	r := deployTestRunner(t)
	r.secrets = []string{"first-line-of-it\nsecond-line-of-it"}
	path := filepath.Join(t.TempDir(), "setup.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 8185)+"second-line-of-it end"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.collectLog(proto.DeployPackagePlan{PackageID: "app"}, "install", path)
	got := strings.ReplaceAll(deployLogText(t, r), path+"\n", "")
	if strings.Contains(got, "second-") || strings.Contains(got, "line-of-it") {
		t.Errorf("log: %s", strings.ReplaceAll(got, "x", ""))
	}
}
