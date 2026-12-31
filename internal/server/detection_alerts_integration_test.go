package server

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An event that several indicators describe is a finding of each: the one
// that comes first may be the harmless one.
func TestEveryMatchingIndicatorHasItsFinding(t *testing.T) {
	f := newMCPFixture(t)
	word := strings.ReplaceAll(idgen.New("w"), "-", "")
	add := func(kind, value string) string {
		i := store.IOC{ID: idgen.New("ioc-"), Name: idgen.New("name-"), Kind: kind, Value: value, Severity: "warning", Enabled: true}
		if _, err := f.st.UpsertIOC(f.ctx, i); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteIOC(context.Background(), i.ID) })
		return i.ID
	}
	want := []string{
		add(store.IOCFilePath, word), add(store.IOCFilePath, "/etc/cron.d/"+word),
		add(store.IOCProcessName, word), add(store.IOCProcessName, strings.ToUpper(word)+" "),
	}
	now := time.Now().UTC()
	if err := f.s.handleFileEvents(f.ctx, idgen.New("m-"), proto.FileEventBatch{AgentID: f.agent, Until: now,
		Events: []proto.FileEvent{{Path: "/etc/cron.d/" + word, Op: "create", At: now}}}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.handleProcessEvents(f.ctx, idgen.New("m-"), proto.ProcessEventBatch{AgentID: f.agent, Until: now,
		Events: []proto.ProcessEvent{{Name: word, At: now}}}); err != nil {
		t.Fatal(err)
	}
	all, err := f.st.ListIOCFindings(f.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range want {
		if !slices.ContainsFunc(all, func(x store.IOCFinding) bool { return x.IOCID == id && x.AgentID == f.agent }) {
			t.Errorf("indicator %d matched and has no finding", i)
		}
	}
}
