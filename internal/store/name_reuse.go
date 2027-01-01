package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Schedules, dashboards, approvals and the rest say by username whose they
// are, and run with what that account may do. What a deleted account leaves
// behind keeps its name, so that its history can be read. An account made
// later with the same name must not find itself the owner.

const deletedOwnerSuffix = " (deleted)"

// ErrNameReserved is a username no new account may have.
var ErrNameReserved = errors.New(`a username cannot end in "` + deletedOwnerSuffix + `" or start with "token:" or "trigger:": mustra uses those itself`)

// ReservedUsername reports whether name is one that mustra gives to owners
// that are not accounts: API tokens, triggers and deleted accounts.
func ReservedUsername(name string) bool {
	return strings.HasSuffix(name, deletedOwnerSuffix) || strings.HasPrefix(name, "token:") || strings.HasPrefix(name, "trigger:")
}

// releaseName gives what still belongs to name to "name (deleted)". It is
// part of every write that gives the name to an account that did not have it,
// and not of the deletion: accounts deleted by older servers are covered too.
func releaseName(ctx context.Context, tx pgx.Tx, name string) error {
	to := name + deletedOwnerSuffix
	// An older server may have let somebody be called that.
	for n := 2; ; n++ {
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)`, to).Scan(&taken); err != nil {
			return fmt.Errorf("release the name: %w", err)
		}
		if !taken {
			break
		}
		to = fmt.Sprintf("%s (%d)%s", name, n, deletedOwnerSuffix)
	}
	moved, err := moveOwner(ctx, tx, name, to)
	if err != nil || len(moved) == 0 {
		return err
	}
	detail, err := json.Marshal(map[string]any{"now_owned_by": to, "records": moved})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events (action, actor, target, outcome, severity, detail)
		VALUES ('users.name_reused', 'system', $1, 'success', 'notice', $2)`, name, detail); err != nil {
		return fmt.Errorf("record the reused name: %w", err)
	}
	return nil
}
