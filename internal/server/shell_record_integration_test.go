package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// The transcript says what a command printed and how it ended, also when the
// output holds a NUL and when nobody was left waiting for the answer.
func TestShellTranscriptKeepsTheOutcome(t *testing.T) {
	s, ids := sensorIngestFixture(t, 1)
	ctx := context.Background()
	agent := ids[0]
	admin := &store.User{ID: idgen.New("usr-"), Username: "root", IsAdmin: true}
	sess := store.ShellSession{ID: idgen.New("sh-"), AgentID: agent, OpenedBy: "root", OpenedByID: admin.ID, WorkingDir: "/"}
	if err := s.store.CreateShellSession(ctx, sess); err != nil {
		t.Fatal(err)
	}

	reqCtx, leave := context.WithCancel(auth.WithUser(ctx, admin))
	defer leave()
	var pending string // the transcript's output while the endpoint works
	sub, err := s.nc.Subscribe(bnats.Shell(agent), func(m *nats.Msg) {
		var req proto.ShellRequest
		_ = json.Unmarshal(m.Data, &req)
		if req.Command == "slow" {
			if tr, err := s.store.GetSessionTranscript(ctx, sess.ID); err == nil && tr != nil && tr.Commands[0].ExitCode != 0 {
				pending = tr.Commands[0].Output
			}
			leave()
			time.Sleep(100 * time.Millisecond)
		}
		b, _ := json.Marshal(proto.ShellReply{Output: "one\x00two", ExitCode: 7, WorkingDir: "/srv"})
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	_ = s.nc.Flush()

	for _, c := range []struct {
		command string
		ctx     context.Context
	}{{"cat /proc/1/cmdline", auth.WithUser(ctx, admin)}, {"slow", reqCtx}} {
		r := httptest.NewRequestWithContext(c.ctx, http.MethodPost, "/", strings.NewReader(`{"command":"`+c.command+`"}`))
		r.SetPathValue("id", sess.ID)
		s.handleShellExec(httptest.NewRecorder(), r)
		tr, err := s.store.GetSessionTranscript(ctx, sess.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := tr.Commands[0]; got.Command != c.command || got.Output != "onetwo" || got.ExitCode != 7 {
			t.Errorf("%s is recorded as %q, exit %d", c.command, got.Output, got.ExitCode)
		}
	}
	if !strings.Contains(pending, "no answer") {
		t.Errorf("a command still running is recorded as %q", pending)
	}
	if got, err := s.store.GetShellSession(ctx, sess.ID); err != nil || got.WorkingDir != "/srv" {
		t.Errorf("working directory %+v %v", got, err)
	}
}

// Output that was cut must not read as all there was: the transcript is what
// somebody goes by later, and the page's own note is gone by then.
func TestShellTranscriptSaysThatOutputWasCut(t *testing.T) {
	for _, c := range []struct {
		reply proto.ShellReply
		want  string
	}{
		{proto.ShellReply{Output: "all of it\n"}, "all of it\n"},
		{proto.ShellReply{Output: "the start", Truncated: true}, "the start" + shellCutNote},
		{proto.ShellReply{Output: "the start", Truncated: true, Error: "command timed out after 1m0s"}, "the start" + shellCutNote + "\nerror: command timed out after 1m0s"},
		{proto.ShellReply{Error: "not allowed"}, "error: not allowed"},
	} {
		if got := shellLogOutput(c.reply); got != c.want {
			t.Errorf("%+v is recorded as %q, want %q", c.reply, got, c.want)
		}
	}
}
