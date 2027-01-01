package store

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Removing an endpoint changes nothing on the machine: one that is isolated
// stays so, and must still be releasable when its agent registers again.
func TestRemovingAnEndpointKeepsItsQuarantine(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	for name, remove := range map[string]func(id string) error{
		"removed": func(id string) error { return s.DeleteAgent(ctx, id) },
		"purged": func(id string) error {
			if _, err := s.pool.Exec(ctx, `UPDATE agents SET managed = false, retired_at = now() - interval '3000 days' WHERE agent_id = $1`, id); err != nil {
				return err
			}
			_, err := s.PurgeRetiredAgents(ctx, 2900*24*time.Hour)
			return err
		},
	} {
		for state, kept := range map[string]bool{QuarantineQuarantined: true, QuarantineReleaseFailed: true, QuarantineQuarantining: true, QuarantineReleased: false, QuarantineFailed: false} {
			t.Run(name+" "+state, func(t *testing.T) {
				agent, action := testAgent(t, s), idgen.New("act-")
				// The row must not outlive the test.
				t.Cleanup(func() { _, _ = s.pool.Exec(ctx, `DELETE FROM endpoint_quarantine WHERE agent_id = $1`, agent) })
				if ok, err := s.BeginEndpointQuarantine(ctx, EndpointQuarantine{AgentID: agent, State: QuarantineQuarantining, Reason: "INC-1", ActionID: action},
					[]string{QuarantineReleased}, time.Minute); err != nil || !ok {
					t.Fatal(ok, err)
				}
				if state != QuarantineQuarantining {
					if ok, err := s.FinishEndpointQuarantine(ctx, agent, action, state, "", "nftables", nil); err != nil || !ok {
						t.Fatal(ok, err)
					}
				}
				if err := remove(agent); err != nil {
					t.Fatal(err)
				}
				list, err := s.ListEndpointQuarantines(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, q := range list {
					if q.AgentID == agent {
						t.Error("an endpoint that is not in the inventory is listed")
					}
				}
				if err := s.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "back", OS: "linux"}); err != nil {
					t.Fatal(err)
				}
				q, err := s.GetEndpointQuarantine(ctx, agent)
				if err != nil {
					t.Fatal(err)
				}
				if kept && (q == nil || q.State != state || q.Hostname != "back" || q.Reason != "INC-1") || !kept && q != nil {
					t.Errorf("after it registered again: %+v", q)
				}
			})
		}
	}
}
