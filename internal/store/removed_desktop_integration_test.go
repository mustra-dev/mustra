package store

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// A desktop that no grant allowed went on after its endpoint was removed, until
// it was closed: with a grant, the grant goes with the endpoint and ends it.
func TestADesktopEndsWhenItsEndpointIsRemoved(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	agent, desk := idgen.New("agt-"), idgen.New("rs")
	s.testExec(t, `INSERT INTO agents (agent_id, hostname, os, arch, site) VALUES ($1,'h','linux','amd64','')`, agent)
	t.Cleanup(func() { s.testExec(t, `DELETE FROM remote_sessions WHERE id = $1`, desk) })
	if err := s.CreateRemoteSession(ctx, RemoteSession{ID: desk, AgentID: agent, Hostname: "h", Username: "ann", Protocol: "rdp", Provider: "guacamole"}); err != nil {
		t.Fatal(err)
	}
	reason := func() string {
		due, err := s.RemoteSessionsToEnd(ctx, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range due {
			if d.ID == desk {
				return d.EndReason
			}
		}
		return ""
	}
	if got := reason(); got != "" {
		t.Errorf("ended as %q with its endpoint there", got)
	}
	if err := s.DeleteAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if got := reason(); got != "endpoint removed" {
		t.Errorf("ended as %q, want endpoint removed", got)
	}
}
