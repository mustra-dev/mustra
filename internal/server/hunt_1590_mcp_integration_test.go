package server

import (
	"context"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// An empty answer about a policy or an endpoint that does not exist reads as
// "no drift" and "no containers".
func TestMCPUnknownNamesAreNotEmptyAnswers(t *testing.T) {
	f := newMCPFixture(t)
	var drift mcpEnforceDrift
	if e := f.ask("list_enforce_drift", `{"policy":"no such policy"}`, &drift); !strings.Contains(e, "no Enforce policy") {
		t.Errorf("unknown policy: %q %+v", e, drift)
	}
	name := idgen.New("SSH-")
	p := store.EnforcePolicy{ID: idgen.New("enf-"), Name: name, Mode: "report", CreatedBy: "t"}
	if err := f.st.UpsertEnforcePolicy(f.ctx, p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteEnforcePolicy(context.Background(), p.ID) })
	for _, by := range []string{p.ID, name, strings.ToUpper(name)} {
		if e := f.ask("list_enforce_drift", `{"policy":"`+by+`"}`, &drift); e != "" {
			t.Errorf("%s: %s", by, e)
		}
	}
	var containers mcpContainers
	for _, args := range []string{`{"hostname":"no-such-host"}`, `{"agent_id":"agt-none"}`} {
		if e := f.ask("list_containers", args, &containers); !strings.Contains(e, "no endpoint matches") {
			t.Errorf("%s: %q", args, e)
		}
	}
	for _, args := range []string{`{}`, `{"hostname":"` + strings.ToUpper(f.host) + `"}`, `{"agent_id":"` + f.agent + `"}`} {
		if e := f.ask("list_containers", args, &containers); e != "" {
			t.Errorf("%s: %s", args, e)
		}
	}
}
