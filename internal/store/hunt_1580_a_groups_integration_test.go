package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// Each group's members were read on a second connection while the first one
// waited, so as many lists at once as there are connections stood still.
func TestListingGroupsTakesOneConnection(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	s := openRetentionTestStore(t)
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	cfg, err := poolConfig(dsn + sep + "pool_max_conns=1")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	one := &Store{pool: pool}
	user, group := idgen.New("usr-"), idgen.New("grp-")
	s.testExec(t, `INSERT INTO users (id, username, source) VALUES ($1,$1,'scim')`, user)
	s.testExec(t, `INSERT INTO groups (id, display_name) VALUES ($1,$1)`, group)
	s.testExec(t, `INSERT INTO group_members (group_id, user_id) VALUES ($1,$2)`, group, user)
	t.Cleanup(func() {
		s.testExec(t, `DELETE FROM groups WHERE id = $1`, group)
		s.testExec(t, `DELETE FROM users WHERE id = $1`, user)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	list, _, err := one.listGroups(ctx, `id = $1`, []any{group}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || len(list[0].MemberIDs) != 1 || list[0].MemberIDs[0] != user {
		t.Errorf("listed %+v", list)
	}
}
