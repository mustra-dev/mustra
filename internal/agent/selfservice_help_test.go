package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

func helpAgent(t *testing.T) *Agent {
	st, err := OpenStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Agent{agentID: "agt-help", store: st, logger: log, pub: newDurablePublisher(&gonats.Conn{}, nil, st, log)}
}

func helpOn(a *Agent) {
	a.updateHelp(proto.SelfServiceReply{OK: true, Help: &proto.SelfServiceHelp{Enabled: true}})
}

func postHelp(a *Agent, body string) (ok bool, msg string) {
	rec := httptest.NewRecorder()
	a.handleSelfServiceHelp(rec, httptest.NewRequest(http.MethodPost, "/api/help", strings.NewReader(body)))
	var out struct {
		OK             bool
		Message, Error string
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.OK, out.Message + out.Error
}

// Offline, a request waits in the outbox as an action result, and what the
// agent keeps of it is not what it said.
func TestHelpRequestQueuesOffline(t *testing.T) {
	a := helpAgent(t)
	if ok, msg := postHelp(a, `{"subject":"x","text":"y"}`); ok || !strings.Contains(msg, "turned off") {
		t.Fatalf("before a server offered it: %v %q", ok, msg)
	}
	helpOn(a)
	ok, msg := postHelp(a, `{"subject":"  Printer\u0007 is\n jammed ","text":"It says \u202eoops\r\nagain"}`)
	if !ok || !strings.Contains(msg, "as soon as this computer reaches") {
		t.Fatalf("%v %q", ok, msg)
	}
	batch, err := a.store.PeekBatch(10)
	if err != nil || len(batch) != 1 {
		t.Fatalf("outbox: %d %v", len(batch), err)
	}
	if batch[0].Msg.Subject != "beacon.agent.agt-help.actionresult" {
		t.Fatalf("subject %s", batch[0].Msg.Subject)
	}
	var res proto.AgentActionResult
	if err := json.Unmarshal(batch[0].Msg.Payload, &res); err != nil {
		t.Fatal(err)
	}
	if res.Kind != proto.KindHelpRequest || res.Help == nil || res.Help.Subject != "Printer is jammed" || res.Help.Text != "It says oops\nagain" {
		t.Fatalf("sent %+v %+v", res, res.Help)
	}
	raw, _ := a.store.LoadHelp()
	if strings.Contains(string(raw), "Printer") || !strings.Contains(string(raw), res.ActionID) {
		t.Fatalf("kept %s", raw)
	}
	// The server's word on it reaches the window.
	a.updateHelp(proto.SelfServiceReply{OK: true, Help: &proto.SelfServiceHelp{Enabled: true,
		Requests: []proto.HelpRequestStatus{{ID: res.ActionID, Status: "in_progress"}, {ID: "help-other", Status: "new"}}}})
	if sent := a.helpForWindow()["requests"].([]helpSent); len(sent) != 1 || sent[0].Status != "in_progress" {
		t.Fatalf("window shows %+v", sent)
	}
}

func TestHelpRequestLimits(t *testing.T) {
	a := helpAgent(t)
	helpOn(a)
	for name, body := range map[string]string{
		"empty":        `{"subject":" ","text":"y"}`,
		"long subject": `{"subject":"` + strings.Repeat("a", proto.MaxHelpSubject+1) + `","text":"y"}`,
		"long text":    `{"subject":"x","text":"` + strings.Repeat("a", proto.MaxHelpText+1) + `"}`,
		"huge":         `{"subject":"x","text":"` + strings.Repeat("a", maxHelpBody) + `"}`,
	} {
		if ok, _ := postHelp(a, body); ok {
			t.Errorf("%s was accepted", name)
		}
	}
	for i := range helpPerHour {
		if ok, msg := postHelp(a, `{"subject":"x","text":"y"}`); !ok {
			t.Fatalf("request %d: %s", i, msg)
		}
	}
	if ok, msg := postHelp(a, `{"subject":"x","text":"y"}`); ok || !strings.Contains(msg, "several requests") {
		t.Fatalf("past the limit: %v %q", ok, msg)
	}
	if n, _ := a.store.Pending(); n != helpPerHour {
		t.Fatalf("%d queued", n)
	}

	now := time.Now()
	at := func(n int, ago time.Duration) (out []helpSent) {
		for range n {
			out = append(out, helpSent{At: now.Add(-ago)})
		}
		return out
	}
	for _, c := range []struct {
		sent []helpSent
		ok   bool
	}{
		{nil, true}, {at(helpPerHour, 2*time.Hour), true}, {at(helpPerDay, 2*time.Hour), false}, {at(helpPerDay, 25*time.Hour), true},
		{at(helpPerHour, -10*time.Minute), false}, {at(helpPerDay, -48*time.Hour), true},
	} {
		if got := helpAllowed(c.sent, now) == ""; got != c.ok {
			t.Errorf("%+v: allowed %v", c.sent, got)
		}
	}
}

// A request that never reached the outbox is not listed as sent.
func TestHelpRequestThatCannotBeQueued(t *testing.T) {
	a := helpAgent(t)
	helpOn(a)
	err := a.sendHelp(context.Background(), proto.HelpRequest{Subject: "x", Text: "y"}, func(context.Context, string, []byte) error { return errors.New("disk full") })
	if err == nil {
		t.Fatal("reported as sent")
	}
	if sent := a.helpForWindow()["requests"].([]helpSent); len(sent) != 0 {
		t.Fatalf("listed %+v", sent)
	}
}

// Offline keeps the form; an older server, or one that turned it off, takes
// it away.
func TestHelpFormFollowsTheServer(t *testing.T) {
	a := helpAgent(t)
	helpOn(a)
	a.updateHelp(proto.SelfServiceReply{Error: "the mustra server didn't answer"})
	if a.helpForWindow() == nil {
		t.Error("gone when offline")
	}
	a.updateHelp(proto.SelfServiceReply{OK: true})
	if a.helpForWindow() != nil {
		t.Error("offered with a server that does not know it")
	}
	helpOn(a)
	a.updateHelp(proto.SelfServiceReply{OK: true, Help: &proto.SelfServiceHelp{}})
	if a.helpForWindow() != nil {
		t.Error("offered after it was turned off")
	}
}
