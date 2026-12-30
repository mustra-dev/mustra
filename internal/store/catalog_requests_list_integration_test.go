package store

import (
	"context"
	"os"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// The list ended after the 200 newest, whatever their state: a request that
// still waited could no longer be decided, nor an approval taken back.
func TestCatalogRequestsKeepWhatIsOpen(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to disposable Postgres")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	agent, pkg := idgen.New("agt-"), idgen.New("sw-")
	if err := s.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: agent, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(context.Background(), agent) })
	if _, err := s.UpsertSoftwarePackage(ctx, SoftwarePackage{ID: pkg, Name: pkg, Enabled: true, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteSoftwarePackage(context.Background(), pkg) })
	add := func(id, status string, days int) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, `INSERT INTO catalog_requests (id, item_id, agent_id, status, requested_at)
			VALUES ($1, $2, $3, $4, now() - make_interval(days => $5))`, id, pkg, agent, status, days); err != nil {
			t.Fatal(err)
		}
	}
	for _, status := range []string{"pending", "approved", "denied"} {
		add(agent+status, status, 400)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO catalog_requests (id, item_id, agent_id, status)
		SELECT $2 || n, $1, $2, 'denied' FROM generate_series(1, 200) n`, pkg, agent); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListCatalogRequests(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for i, r := range list {
		found[r.ID] = true
		if i > 0 && r.RequestedAt.After(list[i-1].RequestedAt) {
			t.Fatal("not newest first")
		}
	}
	if !found[agent+"pending"] || !found[agent+"approved"] {
		t.Errorf("of %d listed, the one waiting: %v, the approved one: %v", len(list), found[agent+"pending"], found[agent+"approved"])
	}
	if found[agent+"denied"] {
		t.Error("old decisions are listed without end")
	}
}
