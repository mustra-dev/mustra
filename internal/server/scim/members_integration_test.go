package scim

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// A lookup that fails is not an account that may not be in the group: left
// out of a replace, the person loses what the group gives them.
func TestMembersThatCannotBeLookedUpAreAnError(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := New(st, "", slog.New(slog.DiscardHandler))
	if ids, err := s.scimMembers(context.Background(), []string{"usr-none"}); err != nil || len(ids) != 0 {
		t.Errorf("an unknown account gave %v %v", ids, err)
	}
	st.Close()
	if ids, err := s.scimMembers(context.Background(), []string{"usr-none"}); err == nil {
		t.Errorf("a failed lookup gave %v and no error", ids)
	}
}
