//go:build windows

package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
)

// The real event log: more event IDs than one selection may hold, a rule on
// a classic event's unnamed data, and a log that does not exist.
func TestFollowRealEventLog(t *testing.T) {
	w, err := eventlog.Open("mustra-test")
	if err != nil {
		t.Skipf("cannot write to the event log: %v", err)
	}
	defer w.Close()
	rule := "title: t\nlogsource:\n  product: windows\n  service: application\ndetection:\n  selection:\n    Provider_Name: mustra-test\n    EventID: ["
	for i := range 60 {
		rule += fmt.Sprintf("%d, ", 100+i)
	}
	marker := fmt.Sprintf("marker-%d", time.Now().UnixNano())
	rule += "999]\n    Data|contains: " + marker + "\n  condition: selection\n"
	set, bad := compileLogRules([]proto.LogRule{{Name: "t", Source: rule}}, "windows")
	if len(bad) > 0 {
		t.Fatal(bad)
	}
	r := &recorder{agent: &Agent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), logs: newLogFollow()}, events: make(chan proto.RecorderEvent, 16)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opened := make(chan error, 1)
	l := &logReader{r: r, channel: "Application", rules: set["Application"]}
	go r.followChannel(ctx, channelFollow{channel: l.channel, query: eventQuery(l.channel, l.rules.ids),
		handle: func(e winEvent) { l.see(ctx, e.At, windowsLogFields(e)) },
		opened: func() { opened <- nil }, failed: func(err error) { opened <- err }})
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{77, 155, 999} { // 77 is not in the rule
		if err := w.Info(id, marker); err != nil {
			t.Skipf("cannot write to the event log: %v", err)
		}
	}
	for _, want := range []string{"155", "999"} {
		select {
		case ev := <-r.events:
			if ev.Kind != sigma.KindLog || ev.Op != "Application" || ev.Fields["EventID"] != want || ev.Fields["Data"] != marker {
				t.Errorf("%+v", ev)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("event %s did not arrive", want)
		}
	}
	if _, err := subscribeEvents("mustra/none", eventQuery("mustra/none", map[string]bool{"1": true})); err != errEvtChannelNotFound {
		t.Errorf("a missing log: %v", err)
	}
}

// Which of the logs that rules can name this Windows has; for the reader of
// the test's output, since it depends on the edition.
func TestSigmaChannelsExist(t *testing.T) {
	found := 0
	for _, s := range sigma.Services {
		for _, ch := range s.Channels {
			if s.Product != "windows" || s.Category {
				continue
			}
			sub, err := subscribeEvents(ch, eventQuery(ch, map[string]bool{"1": true}))
			if err != nil {
				t.Logf("%s: %q: %v", s.Name, ch, err)
				continue
			}
			sub.Close()
			found++
		}
	}
	if found < 10 {
		t.Errorf("only %d logs could be opened", found)
	}
}
