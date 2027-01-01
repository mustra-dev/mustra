package agent

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Nothing a program was started with is reported with its password in it.
func TestProcessHistoryHidesSecrets(t *testing.T) {
	pw := newTestProcWatcher()
	pw.record(proto.ProcessEvent{PID: 7, Name: "psql", Cmdline: "psql postgres://app:made-up@db/app",
		ParentCmdline: "sh -c PGPASSWORD=made-up psql -h db"})
	for _, ev := range pw.pending {
		if ev.Cmdline != "psql postgres://app:[redacted]@db/app" || ev.ParentCmdline != "sh -c PGPASSWORD=[redacted] psql -h db" {
			t.Errorf("recorded %q from %q", ev.Cmdline, ev.ParentCmdline)
		}
	}
	if len(pw.pending) != 1 {
		t.Fatal("not recorded")
	}
}
