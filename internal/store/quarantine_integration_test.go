package store

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The quarantine row moves only by allowed transitions, an operation left
// unanswered can be replaced once it is stale, and only the operation the
// row waits on can finish it.
func TestEndpointQuarantineTransitions(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := testAgent(t, s)
	begin := func(state, action string, from ...string) bool {
		t.Helper()
		ok, err := s.BeginEndpointQuarantine(ctx, EndpointQuarantine{AgentID: agent, State: state, Reason: "r-" + action,
			RequestedBy: "jdoe", ActionID: action, RunID: "run-" + action,
			Allow: []proto.QuarantineAllow{{CIDR: "192.0.2.7/32", Port: 22, Protocol: "tcp"}}}, from, 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	applyFrom := []string{QuarantineReleased, QuarantineFailed, QuarantineUnsupported}
	releaseFrom := []string{QuarantineQuarantined, QuarantineFailed, QuarantineReleaseFailed}

	if q, err := s.GetEndpointQuarantine(ctx, agent); err != nil || q != nil {
		t.Fatalf("never quarantined: %+v, %v", q, err)
	}
	if begin(QuarantineReleasing, "a0", releaseFrom...) {
		t.Fatal("released an endpoint with no quarantine")
	}
	if !begin(QuarantineQuarantining, "a1", applyFrom...) {
		t.Fatal("first quarantine refused")
	}
	if begin(QuarantineQuarantining, "a2", applyFrom...) {
		t.Fatal("a second change started while one is in progress")
	}
	// Silent for longer than the stale limit: replaceable.
	if _, err := s.pool.Exec(ctx, `UPDATE endpoint_quarantine SET updated_at = now() - interval '11 minutes' WHERE agent_id = $1`, agent); err != nil {
		t.Fatal(err)
	}
	if !begin(QuarantineQuarantining, "a2", applyFrom...) {
		t.Fatal("a stale operation pinned the endpoint")
	}
	// The replaced operation's result is ignored.
	if ok, err := s.FinishEndpointQuarantine(ctx, agent, "a1", QuarantineQuarantined, "late", "nftables", nil); err != nil || ok {
		t.Fatalf("a superseded result applied: %v %v", ok, err)
	}
	if ok, err := s.FinishEndpointQuarantine(ctx, agent, "a2", QuarantineQuarantined, "done", "nftables", []string{"broker 203.0.113.10:4222"}); err != nil || !ok {
		t.Fatalf("finish: %v %v", ok, err)
	}
	q, err := s.GetEndpointQuarantine(ctx, agent)
	if err != nil {
		t.Fatal(err)
	}
	if q.State != QuarantineQuarantined || q.Hostname != "ts-host" || q.Backend != "nftables" || q.QuarantinedAt == nil ||
		len(q.Allow) != 1 || q.Allow[0].Port != 22 || q.Reason != "r-a2" || q.Kept[0] != "broker 203.0.113.10:4222" {
		t.Fatalf("state %+v", q)
	}
	first := *q.QuarantinedAt
	// A re-apply report keeps when isolation began; an empty backend keeps
	// the known one.
	if _, err := s.FinishEndpointQuarantine(ctx, agent, "a2", QuarantineQuarantined, "re-applied", "", nil); err != nil {
		t.Fatal(err)
	}
	if q, _ = s.GetEndpointQuarantine(ctx, agent); !q.QuarantinedAt.Equal(first) || q.Backend != "nftables" {
		t.Errorf("re-apply changed %v / %q", q.QuarantinedAt, q.Backend)
	}
	if begin(QuarantineQuarantining, "a3", applyFrom...) {
		t.Fatal("quarantined twice")
	}
	if !begin(QuarantineReleasing, "a3", releaseFrom...) {
		t.Fatal("release refused")
	}
	if q, _ = s.GetEndpointQuarantine(ctx, agent); q.Allow[0].CIDR != "192.0.2.7/32" {
		t.Errorf("release dropped the exceptions: %+v", q.Allow)
	}
	if _, err := s.FinishEndpointQuarantine(ctx, agent, "a3", QuarantineReleased, "Released", "", nil); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListEndpointQuarantines(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.AgentID == agent {
			t.Error("a released endpoint is listed")
		}
	}
	if !begin(QuarantineQuarantining, "a4", applyFrom...) {
		t.Fatal("quarantine after release refused")
	}
}
