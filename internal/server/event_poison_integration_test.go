package server

import (
	"context"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Everybody on an endpoint can choose what a file is called and what they
// write to the system log. Nothing in one event may keep the others of its
// batch from being recorded: a batch that cannot be is dropped after a few
// tries, with every detection in it.
func TestOneEventCannotLoseItsBatch(t *testing.T) {
	s, ids := sensorIngestFixture(t, 1)
	ctx, agent := context.Background(), ids[0]
	word := idgen.New("w-")
	ioc := store.IOC{ID: idgen.New("ioc-"), Name: "path", Kind: store.IOCFilePath, Value: word, Severity: "warning", Enabled: true}
	if _, err := s.store.UpsertIOC(ctx, ioc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.store.DeleteIOC(ctx, ioc.ID) })

	letters := make([]byte, 3800) // that do not compress to what an index takes
	for i := range letters {
		letters[i] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"[rand.IntN(64)]
	}
	long := "/etc/cron.d/" + word + "/" + string(letters)
	now := time.Now().UTC()
	files := proto.FileEventBatch{AgentID: agent, Until: now, Events: []proto.FileEvent{
		{Path: long + "1", Op: "write", At: now}, {Path: long + "2", Op: "write", At: now},
		{Path: "/etc/cron.d/" + word + "\x00nul", Op: "write", At: now}, {Path: "/etc/cron.d/" + word, Op: "write", At: now}}}
	for range 2 { // seen again, it is the same finding
		if err := s.handleFileEvents(ctx, idgen.New("m-"), files); err != nil {
			t.Errorf("file events: %v", err)
		}
	}
	all, err := s.store.ListIOCFindings(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	findings := slices.DeleteFunc(all, func(f store.IOCFinding) bool { return f.IOCID != ioc.ID })
	if len(findings) != 4 {
		t.Errorf("%d findings, want one for each path", len(findings))
	}
	events, err := s.store.ListFileEvents(ctx, agent, false, 100)
	if err != nil || len(events) != 8 {
		t.Errorf("%d file events recorded (%v), want 8", len(events), err)
	}

	bad := "a\x00b\xffc"
	if err := s.handleRecorderEvents(ctx, idgen.New("m-"), proto.RecorderBatch{AgentID: agent, Until: now, Events: []proto.RecorderEvent{
		{Kind: "log", Summary: bad, Process: bad, User: bad, Op: bad, Fields: map[string]string{bad: bad}, At: now},
		{Kind: "logon", Summary: bad, User: bad, Domain: bad, Source: bad, Reason: bad, At: now},
		{Kind: "logon", Summary: "the one after it", At: now}}}); err != nil {
		t.Errorf("recorder events: %v", err)
	}
	if got, err := s.store.ListRecorderEvents(ctx, "", agent, "the one after it", false, 10); err != nil || len(got) != 1 {
		t.Errorf("%d recorder events after a bad one (%v), want 1", len(got), err)
	}
	if err := s.handleProcessEvents(ctx, idgen.New("m-"), proto.ProcessEventBatch{AgentID: agent, Until: now, Events: []proto.ProcessEvent{
		{Name: bad, Cmdline: bad, Username: bad, Exe: bad, Cwd: bad, ParentName: bad, ParentExe: bad, ParentCmdline: bad, At: now},
		{Name: "after", Cmdline: strings.Repeat("x", 10), At: now}}}); err != nil {
		t.Errorf("process events: %v", err)
	}
}
