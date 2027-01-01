package store

import (
	"context"
	"testing"
)

func TestSavedGroupsAreConvertedOnce(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	const id = "grp-has-value-upgrade"
	save := func() {
		t.Helper()
		if _, err := st.pool.Exec(ctx, `INSERT INTO computer_groups (id, name, kind, match_mode, rules) VALUES ($1, $1, 'dynamic', 'all',
  '[{"field":"installed_apps.publisher","op":"not_exists","value":""}]') ON CONFLICT (id) DO UPDATE SET rules = EXCLUDED.rules`, id); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = st.pool.Exec(ctx, `DELETE FROM computer_groups WHERE id = $1`, id) })
	field := func() string {
		t.Helper()
		if err := keepGroupMembers(ctx, st.pool); err != nil {
			t.Fatal(err)
		}
		g, err := st.GetComputerGroup(ctx, id)
		if err != nil || g == nil {
			t.Fatalf("group: %v, %v", g, err)
		}
		return g.Rules[0].Field
	}
	save()
	if _, err := st.pool.Exec(ctx, `DELETE FROM settings WHERE key = 'migration.has_value_rules'`); err != nil {
		t.Fatal(err)
	}
	if got := field(); got != "installed_apps.count" {
		t.Errorf("a group saved before the upgrade asks about %s", got)
	}
	save()
	if got := field(); got != "installed_apps.publisher" {
		t.Errorf("a rule saved after the upgrade became %s", got)
	}
}
