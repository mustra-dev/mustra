package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// What names a deleted record no longer names it. A rule set kept a deleted
// rule's ID, and every later save of the set was refused for it.
func TestDeletingTakesTheReferencesAlong(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	id := func(prefix string) string { return idgen.New(prefix) }

	keep, gone, left := id("rvr-"), id("rvr-"), id("rvr-")
	for _, r := range []string{keep, gone, left} {
		must(s.UpsertRevealRule(ctx, RevealRule{ID: r, Name: r}))
	}
	set := id("rset-")
	must(s.UpsertRevealRuleSet(ctx, RevealRuleSet{ID: set, Name: set, RuleIDs: []string{gone, keep, left}}))

	yaraKeep, yaraGone, yaraLeft := id("rule-"), id("rule-"), id("rule-")
	for _, r := range []string{yaraKeep, yaraGone, yaraLeft} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO detection_rules (id, kind, name, source) VALUES ($1, 'yara', $1, '')`, r); err != nil {
			t.Fatal(err)
		}
	}
	several, single := id("ysch-"), id("ysch-")
	for sched, rules := range map[string][]string{several: {yaraGone, yaraKeep, yaraLeft}, single: {yaraGone}} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO yara_schedules (id, name, kind, paths, rule_ids) VALUES ($1, $1, 'daily', '{/tmp}', $2)`, sched, rules); err != nil {
			t.Fatal(err)
		}
	}

	pkg, pkgLeft, other, msg, msgLeft := id("sw-"), id("sw-"), id("sw-"), id("eun-"), id("eun-")
	for _, p := range []string{pkg, pkgLeft, other} {
		_, err := s.UpsertSoftwarePackage(ctx, SoftwarePackage{ID: p, Name: p, Commands: map[string]SoftwareOps{}})
		must(err)
	}
	for _, m := range []string{msg, msgLeft} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO eun_messages (id, name, title) VALUES ($1, $1, $1)`, m); err != nil {
			t.Fatal(err)
		}
	}
	schedules := map[string]string{id("sched-"): msg, id("sched-"): msgLeft}
	next := time.Now().Add(time.Hour)
	for sched, m := range schedules {
		_, err := s.UpsertScheduledAction(ctx, ScheduledAction{ID: sched, Name: sched, PackageID: other, Operation: "install", Kind: "daily", TimeOfDay: "03:00",
			NotifyMessageID: m, NextRunAt: &next})
		must(err)
	}
	tracked := map[string]string{id("trk-"): pkg, id("trk-"): pkgLeft}
	for tr, p := range tracked {
		if _, err := s.pool.Exec(ctx, `INSERT INTO tracked_products (id, product_key, name, package_id) VALUES ($1, $1, $1, $2)`, tr, p); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{`reveal_rules`, `reveal_rule_sets`, `detection_rules`, `yara_schedules`, `software_packages`, `eun_messages`, `scheduled_actions`, `tracked_products`} {
			_, _ = s.pool.Exec(context.Background(), `DELETE FROM `+q+` WHERE id = ANY($1)`,
				append(slices.Collect(keys(schedules, tracked)), keep, gone, left, set, yaraKeep, yaraGone, yaraLeft, several, single, pkg, pkgLeft, other, msg, msgLeft))
		}
	})

	check := func(when string, rules, yara []string, others map[string]string) {
		t.Helper()
		if got, err := s.GetRevealRuleSet(ctx, set); err != nil || !slices.Equal(got.RuleIDs, rules) {
			t.Errorf("%s: the set names %v, want %v (%v)", when, got.RuleIDs, rules, err)
		}
		if got, err := s.GetYaraSchedule(ctx, several); err != nil || !slices.Equal(got.RuleIDs, yara) {
			t.Errorf("%s: the YARA schedule names %v, want %v (%v)", when, got.RuleIDs, yara, err)
		}
		// No rules means every rule, which nobody asked this one to run.
		if got, err := s.GetYaraSchedule(ctx, single); err != nil || !slices.Equal(got.RuleIDs, []string{yaraGone}) {
			t.Errorf("%s: a schedule for one rule now names %v (%v)", when, got.RuleIDs, err)
		}
		for sched, m := range schedules {
			if got, err := s.GetScheduledAction(ctx, sched); err != nil || got.NotifyMessageID != others[m] {
				t.Errorf("%s: a schedule's notice is %q, want %q (%v)", when, got.NotifyMessageID, others[m], err)
			}
		}
		for tr, p := range tracked {
			if got, err := s.GetTrackedProduct(ctx, tr); err != nil || got.PackageID != others[p] {
				t.Errorf("%s: a tracked product's package is %q, want %q (%v)", when, got.PackageID, others[p], err)
			}
		}
	}
	must(s.DeleteRevealRule(ctx, gone))
	must(s.DeleteDetectionRule(ctx, yaraGone))
	must(s.DeleteEUNMessage(ctx, msg))
	must(s.DeleteSoftwarePackage(ctx, pkg))
	check("deleted", []string{keep, left}, []string{yaraKeep, yaraLeft}, map[string]string{msgLeft: msgLeft, pkgLeft: pkgLeft})

	// Deleted by a server from before this: the next start tidies up.
	for table, r := range map[string]string{"reveal_rules": left, "detection_rules": yaraLeft, "eun_messages": msgLeft, "software_packages": pkgLeft} {
		if _, err := s.pool.Exec(ctx, `DELETE FROM `+table+` WHERE id = $1`, r); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		must(applySchema(ctx, s.pool))
		check("upgraded", []string{keep}, []string{yaraKeep}, map[string]string{})
	}
}

func keys(ms ...map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for _, m := range ms {
			for k := range m {
				if !yield(k) {
					return
				}
			}
		}
	}
}
