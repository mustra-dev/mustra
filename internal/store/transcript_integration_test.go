package store

import (
	"context"
	"os"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// A recorded session can be read however many came after it.
func TestOldSessionTranscriptIsFound(t *testing.T) {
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
	if err := s.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "h-" + agent, OS: "linux", Arch: "amd64", Version: "1"}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s.DeleteAgent(context.Background(), agent)
		_, _ = s.pool.Exec(context.Background(), `DELETE FROM shell_sessions WHERE agent_id = $1`, agent)
	}()
	if _, err := s.pool.Exec(ctx, `
INSERT INTO shell_sessions (id, agent_id, hostname, opened_by, opened_at)
SELECT $1 || '-' || n, $1, 'h-' || $1, 'alice', now() - n * interval '1 minute' FROM generate_series(1, 510) n`, agent); err != nil {
		t.Fatal(err)
	}
	old := agent + "-510"
	if _, err := s.RecordShellCommand(ctx, old, agent, "alice", "uptime"); err != nil {
		t.Fatal(err)
	}
	tr, err := s.GetSessionTranscript(ctx, old)
	if err != nil || tr == nil || tr.ID != old || tr.CommandN != 1 || len(tr.Commands) != 1 || tr.Hostname != "h-"+agent {
		t.Fatalf("transcript %+v %v", tr, err)
	}
	if tr, err := s.GetSessionTranscript(ctx, "sh-none"); err != nil || tr != nil {
		t.Fatalf("an unknown session gave %+v %v", tr, err)
	}
}
