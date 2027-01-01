package agent

import (
	"encoding/json"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Without its patch list an endpoint would install from all of its own
// sources, which the list is there to replace.
func TestPatchSourcesAreNotWidenedWhenTheServerCannotTell(t *testing.T) {
	forget := func() { patchListAnswers.Clear() }
	forget()
	t.Cleanup(forget)
	nc, err := gonats.Connect(natsServerForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	ask := func(install bool) (proto.PatchListReply, error) {
		t.Helper()
		return fetchPatchListOverride(t.Context(), nc, "agt-1", install)
	}

	// Nobody answers: the list of updates may go on, an install may not.
	if got, err := ask(false); err != nil || len(got.Repos) != 0 {
		t.Errorf("listing, no answer: %+v, %v", got, err)
	}
	if got, err := ask(true); err == nil {
		t.Errorf("installing, no answer: %+v", got)
	}

	answers := make(chan proto.PatchListReply, 1)
	sub, err := nc.Subscribe(bnats.PatchListQuery("agt-1"), func(m *gonats.Msg) {
		b, _ := json.Marshal(<-answers)
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nc.FlushTimeout(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	broken := proto.PatchListReply{Error: "database away"}
	for _, install := range []bool{false, true} {
		answers <- broken
		if got, err := ask(install); err == nil {
			t.Errorf("install %v, the server could not tell: %+v", install, got)
		}
	}
	answers <- proto.PatchListReply{OSFamily: "apt", Repos: []string{"deb http://x y z"}}
	if got, err := ask(true); err != nil || len(got.Repos) != 1 {
		t.Errorf("a list: %+v, %v", got, err)
	}
	answers <- broken
	if got, err := ask(true); err != nil || len(got.Repos) != 1 {
		t.Errorf("the last answer was not kept: %+v, %v", got, err)
	}
	_ = sub.Unsubscribe()
	for _, install := range []bool{false, true} {
		if got, err := ask(install); err != nil || len(got.Repos) != 1 {
			t.Errorf("install %v, no answer now: %+v, %v", install, got, err)
		}
	}
}
