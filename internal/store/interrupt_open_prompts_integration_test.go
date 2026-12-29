package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// A message the agent still shows after its restart is not lost. What it was
// running is, whatever the agent says.
func TestInterruptLeavesPromptsTheAgentStillHolds(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	agent := idgen.New("agt-")
	if err := s.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: agent}); err != nil {
		t.Fatal(err)
	}
	start := func(kind string) string {
		id := idgen.New("act-")
		if err := s.StartAgentAction(ctx, AgentAction{ID: id, AgentID: agent, Kind: kind, Summary: "x", RequestedBy: "t"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.pool.Exec(ctx, `UPDATE agent_actions SET started_at = $2 WHERE id = $1`, id, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	message, survey, forgotten, patch := start("end_user_notification"), start("survey"), start("survey"), start("patch_apply")
	if _, err := s.InterruptAgentActions(ctx, agent, []string{message, survey, patch}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{message: "started", survey: "started", forgotten: "interrupted", patch: "interrupted"} {
		a, err := s.GetAgentAction(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if a.Status != want {
			t.Errorf("the %s action reads %s, want %s", a.Kind, a.Status, want)
		}
	}
	// An agent before 1.20.0 names none.
	if _, err := s.InterruptAgentActions(ctx, agent, nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.GetAgentAction(ctx, message); a == nil || a.Status != "interrupted" {
		t.Errorf("with no open actions named, the message reads %+v", a)
	}
}
