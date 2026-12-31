package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// onChangeFixture is a server with a YARA rule that scans on change; the
// function gives the files its endpoint was asked to scan since the last call.
func onChangeFixture(t *testing.T) (*mcpFixture, func() []string) {
	t.Helper()
	f := newMCPFixture(t)
	rule := f.yaraRule()
	rule.ScanOnChange, rule.Enabled = true, true
	if _, _, err := f.st.SaveDetectionRule(f.ctx, rule); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var paths []string
	agent := &quarantineAgent{reply: func(c proto.AgentCommand) (proto.AgentCommandResult, error) {
		mu.Lock()
		defer mu.Unlock()
		if c.Yara.MaxFiles <= len(c.Yara.Paths) {
			t.Errorf("%d files with a limit of %d: the scan will be called partial", len(c.Yara.Paths), c.Yara.MaxFiles)
		}
		for _, p := range c.Yara.Paths {
			if strings.HasPrefix(p, "/etc/"+f.host) {
				paths = append(paths, p)
			}
		}
		return proto.AgentCommandResult{OK: true, Output: "scan started"}, nil
	}}
	f.s.agentRequest = agent.request
	return f, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := paths
		paths = nil
		slices.Sort(out)
		return out
	}
}

func (f *mcpFixture) wrote(from, to int) {
	f.t.Helper()
	b := proto.FileEventBatch{AgentID: f.agent, Until: time.Now()}
	for i := from; i < to; i++ {
		b.Events = append(b.Events, proto.FileEvent{Path: fmt.Sprintf("/etc/%s/%05d", f.host, i), Op: "write", At: time.Now().UTC()})
	}
	if err := f.s.handleFileEvents(f.ctx, idgen.New("m-"), b); err != nil {
		f.t.Fatal(err)
	}
}

// A package install writes more files than one scan takes: the others are
// scanned next, and what is beyond the bound is said on the scan.
func TestABurstOfChangedFilesIsScanned(t *testing.T) {
	f, scanned := onChangeFixture(t)
	f.wrote(0, 450)
	var got []string
	for range 3 {
		f.s.flushYaraOnChange(f.ctx)
		more := scanned()
		if len(more) > yaraOnChangeMax {
			t.Errorf("%d files in one scan", len(more))
		}
		got = append(got, more...)
	}
	if n := len(slices.Compact(got)); n != 450 {
		t.Errorf("%d of 450 files were scanned", n)
	}

	f.wrote(1000, 1000+yaraOnChangeQueue+7)
	f.s.flushYaraOnChange(f.ctx)
	list, err := f.st.ListYaraScans(f.ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(sc store.YaraScan) bool { return sc.AgentID == f.agent })
	if i < 0 || !strings.Contains(list[i].LeftOut, "7 changed files") {
		t.Errorf("the scan does not say what was left out: %+v", list[i])
	}
}

// The files that wait for their scan when the server stops are in the
// database: they are scanned when it is back, and those before them are not
// scanned once more at every start.
func TestChangedFilesAreScannedAfterARestart(t *testing.T) {
	f, scanned := onChangeFixture(t)
	restart := func() {
		s := &Server{logger: f.s.logger, store: f.st, live: f.s.live, syslog: &syslogSink{}, agentRequest: f.s.agentRequest}
		f.s = s
		s.resumeYaraOnChange(f.ctx)
	}
	f.s.resumeYaraOnChange(f.ctx)
	f.wrote(0, 2)
	for range 3 { // a mark is one flush behind, for an event being recorded meanwhile
		f.s.flushYaraOnChange(f.ctx)
	}
	if got := scanned(); len(got) != 2 {
		t.Fatalf("scanned %q", got)
	}
	f.wrote(2, 5)
	restart()
	f.s.flushYaraOnChange(f.ctx)
	if got := scanned(); len(got) != 3 || !strings.HasSuffix(got[0], "/00002") {
		t.Errorf("after the restart: %q, want the three that waited", got)
	}

	// Rules that cannot be read are no reason to forget the files.
	f.wrote(5, 6)
	gone, cancel := context.WithCancel(f.ctx)
	cancel()
	f.s.flushYaraOnChange(gone)
	f.s.flushYaraOnChange(f.ctx)
	if got := scanned(); len(got) != 1 {
		t.Errorf("after a failed look at the rules: %q", got)
	}
}
