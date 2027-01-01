package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestProcessSnapshotOfAnOlderAgentIsRedacted(t *testing.T) {
	raw, err := json.Marshal([]proto.ProcessInfo{{PID: 1, Name: "init", Cmdline: "/sbin/init"}, {PID: 2, Name: "tool", Cmdline: "tool --password=made-up --host db"}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := normalizeSnapshotData(proto.SensorProcesses, raw)
	if err != nil {
		t.Fatal(err)
	}
	var procs []proto.ProcessInfo
	if err := json.Unmarshal(out, &procs); err != nil {
		t.Fatal(err)
	}
	if len(procs) != 2 || procs[0].Cmdline != "/sbin/init" || procs[1].Cmdline != "tool --password=[redacted] --host db" {
		t.Errorf("stored %s", out)
	}
	if _, err := normalizeSnapshotData(proto.SensorProcesses, []byte(`{"pid":1}`)); err == nil {
		t.Error("a snapshot of the wrong shape was accepted")
	}
}

// An older agent sends the password. Neither the history nor the finding
// keeps it, and the indicator still matches.
func TestProcessStartOfAnOlderAgentIsRedacted(t *testing.T) {
	f := newMCPFixture(t)
	word := strings.ReplaceAll(idgen.New("w"), "-", "")
	ioc := store.IOC{ID: idgen.New("ioc-"), Kind: store.IOCProcessName, Value: word, Name: word, Severity: "warning", Enabled: true}
	if _, err := f.st.UpsertIOC(f.ctx, ioc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteIOC(context.Background(), ioc.ID) })
	now := time.Now().UTC()
	if err := f.s.handleProcessEvents(f.ctx, idgen.New("m-"), proto.ProcessEventBatch{AgentID: f.agent, Until: now,
		Events: []proto.ProcessEvent{{Name: word, At: now, Cmdline: word + " --password made-up --host db", ParentCmdline: "sh -c PGPASSWORD=made-up x"}}}); err != nil {
		t.Fatal(err)
	}
	rows, err := f.st.ListProcessEvents(f.ctx, f.agent, word, true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Cmdline != word+" --password [redacted] --host db" || rows[0].ParentCmdline != "sh -c PGPASSWORD=[redacted] x" {
		t.Errorf("history: %+v", rows)
	}
	found, err := f.st.ListIOCFindings(f.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, x := range found {
		if x.IOCID == ioc.ID {
			seen = true
			if strings.Contains(x.Context, "made-up") || !strings.Contains(x.Context, "--host db") {
				t.Errorf("finding: %s", x.Context)
			}
		}
	}
	if !seen {
		t.Error("the indicator did not match")
	}
}
