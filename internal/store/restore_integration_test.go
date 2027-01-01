package store

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// ownDatabase opens a store on a database of the test's own: settling a
// restore changes every table's rows, other tests' too.
func ownDatabase(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := "settle_" + strings.ReplaceAll(idgen.New(""), "-", "")[:16]
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		admin.Close(ctx)
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	st, err := Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// What was outstanding when the backup was taken may have been done since: a
// restored server must not patch, erase or reinstall on the strength of it.
func TestSettleRestoreStopsOutstandingWork(t *testing.T) {
	st := ownDatabase(t)
	ctx := context.Background()
	exec := func(sql string) {
		t.Helper()
		if _, err := st.pool.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO agents (agent_id, hostname, os, arch, site) VALUES ('a1','web1','linux','amd64','')`)
	exec(`INSERT INTO software_packages (id, name) VALUES ('p1','tool')`)
	exec(`INSERT INTO deploy_revisions (id, package_id, label, definition, created_by) VALUES ('r1','p1','1','{}','x')`)
	exec(`INSERT INTO mdm_devices (udid) VALUES ('mac1')`)
	const times = ` SELECT k || '-' || w, 'n', %K, CASE w WHEN 'due' THEN now() - interval '3 days 1 hour' ELSE now() + interval '1 hour' END, k <> 'off'
FROM unnest(ARRAY['once','daily','weekly','off']) k, unnest(ARRAY['due','later']) w`
	kinds := strings.Replace(times, "%K", `CASE k WHEN 'off' THEN 'once' ELSE k END`, 1)
	exec(`INSERT INTO patch_schedules (id, name, kind, next_run_at, enabled)` + kinds)
	exec(`INSERT INTO yara_schedules (id, name, kind, next_run_at, enabled)` + kinds)
	exec(`INSERT INTO playbooks (id, name, schedule_kind, next_run_at, enabled)` + kinds)
	exec(`INSERT INTO reports (id, name, schedule_kind, next_run_at, enabled)` + kinds)
	exec(`INSERT INTO scheduled_actions (id, name, kind, next_run_at, enabled, package_id)` + strings.Replace(kinds, "k <> 'off'", "k <> 'off', 'p1'", 1))
	exec(`INSERT INTO deploy_jobs (id, run_id, agent_id, package_id, revision_id, job, status) SELECT 'j-' || s, 'run1', 'a1', 'p1', 'r1', '{}', s FROM unnest(ARRAY['queued','held','running','succeeded']) s`)
	exec(`INSERT INTO agent_actions (id, agent_id, kind, status) VALUES ('j-queued','a1','software_install','started'), ('w1','a1','patch_apply','waiting'), ('s1','a1','patch_apply','started')`)
	exec(`INSERT INTO ring_rollouts (id, kind, source_id, status) SELECT 'ro-' || s, 'patch', s, s FROM unnest(ARRAY['running','halted','completed']) s`)
	exec(`INSERT INTO mdm_commands (uuid, udid, request_type, payload, state) SELECT t || '-' || s, 'mac1', t, '', s
FROM unnest(ARRAY['EraseDevice','DeclarativeManagement']) t, unnest(ARRAY['queued','sent','not_now','acknowledged']) s`)
	exec(`INSERT INTO provisioning_machines (id, mac, install_next_boot, arm_expires_at) VALUES ('m1','52:54:00:00:00:01',true, now() + interval '1 hour'), ('m2','52:54:00:00:00:02',false,NULL)`)

	// Not after an ordinary start.
	if got, err := st.SettleRestore(ctx); err != nil || got != nil {
		t.Fatalf("without a restore: %+v %v", got, err)
	}
	mark := func() {
		t.Helper()
		if err := st.SetSetting(ctx, SettingRestored, "now", ""); err != nil {
			t.Fatal(err)
		}
	}
	mark()
	got, err := st.SettleRestore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Recurring ones move whether on or not, as re-enabling recomputes them.
	want := RestoreSettlement{OneTime: 5 + 2, Recurring: 10, Waiting: 1, DeployJobs: 1, Rollouts: 1, MDM: 3, Installs: 1}
	if got == nil || *got != want {
		t.Errorf("settled %+v, want %+v", got, want)
	}
	check := func(what, sql, want string) {
		t.Helper()
		var have string
		if err := st.pool.QueryRow(ctx, sql).Scan(&have); err != nil || have != want {
			t.Errorf("%s: %q %v, want %q", what, have, err, want)
		}
	}
	for table, kind := range map[string]string{"patch_schedules": "kind", "yara_schedules": "kind", "scheduled_actions": "kind", "playbooks": "schedule_kind", "reports": "schedule_kind"} {
		check(table+" still due", `SELECT count(*)::text FROM `+table+` WHERE enabled AND next_run_at <= now()`, "0")
		check(table+" keep a time to come", `SELECT count(*)::text FROM `+table+` WHERE enabled AND id LIKE '%-later' AND next_run_at BETWEEN now() + interval '59 minutes' AND now() + interval '1 hour'`, "3")
		// The time of day stays, and the next one is not skipped.
		check(table+" next daily", `SELECT (next_run_at - now() BETWEEN interval '22 hours 58 minutes' AND interval '23 hours')::text FROM `+table+` WHERE id = 'daily-due'`, "true")
		check(table+" next weekly", `SELECT (next_run_at - now() BETWEEN interval '3 days 22 hours 58 minutes' AND interval '3 days 23 hours')::text FROM `+table+` WHERE `+kind+` = 'weekly' AND id = 'weekly-due'`, "true")
	}
	check("the playbook itself", `SELECT enabled::text FROM playbooks WHERE id = 'once-due'`, "true")
	check("deployments", `SELECT string_agg(id || '=' || status, ' ' ORDER BY id) FROM deploy_jobs`, "j-held=held j-queued=cancelled j-running=running j-succeeded=succeeded")
	check("actions", `SELECT string_agg(id || '=' || status, ' ' ORDER BY id) FROM agent_actions`, "j-queued=cancelled s1=started w1=cancelled")
	check("rollouts", `SELECT string_agg(id || '=' || status, ' ' ORDER BY id) FROM ring_rollouts`, "ro-completed=completed ro-halted=halted ro-running=halted")
	check("MDM", `SELECT string_agg(uuid || '=' || state, ' ' ORDER BY uuid) FROM mdm_commands WHERE state <> 'acknowledged'`,
		"DeclarativeManagement-not_now=not_now DeclarativeManagement-queued=queued DeclarativeManagement-sent=sent EraseDevice-not_now=cancelled EraseDevice-queued=cancelled EraseDevice-sent=cancelled")
	check("armed machines", `SELECT count(*)::text FROM provisioning_machines WHERE install_next_boot`, "0")

	// Once per restore.
	if got, err := st.SettleRestore(ctx); err != nil || got != nil {
		t.Errorf("a second start settled again: %+v %v", got, err)
	}
	mark()
	if got, err := st.SettleRestore(ctx); err != nil || got == nil || got.Total() != 0 {
		raw, _ := json.Marshal(got)
		t.Errorf("a restore with nothing outstanding: %s %v", raw, err)
	}
}

// A schedule in a zone of its own keeps its local time when a restore moves
// it past a clock change, which whole days of 24 hours would not do.
func TestSettleRestoreKeepsTheLocalTime(t *testing.T) {
	st := ownDatabase(t)
	ctx := context.Background()
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().In(zone)
	// Half a year ago, on the other side of a clock change.
	due := time.Date(now.Year(), now.Month()-6, 15, 22, 0, 0, 0, zone)
	for table, kind := range map[string]string{"patch_schedules": "kind", "playbooks": "schedule_kind", "scheduled_actions": "kind", "reports": "schedule_kind", "yara_schedules": "kind"} {
		extra, value := "", ""
		if table == "scheduled_actions" {
			if _, err := st.pool.Exec(ctx, `INSERT INTO software_packages (id, name) VALUES ('p1','tool')`); err != nil {
				t.Fatal(err)
			}
			extra, value = ", package_id", ", 'p1'"
		}
		if _, err := st.pool.Exec(ctx, `INSERT INTO `+table+` (id, name, `+kind+`, time_of_day, timezone, next_run_at, enabled`+extra+`)
VALUES ('z1', 'n', 'daily', '22:00', 'Europe/Berlin', $1, true`+value+`)`, due); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetSetting(ctx, SettingRestored, "now", ""); err != nil {
		t.Fatal(err)
	}
	got, err := st.SettleRestore(ctx)
	if err != nil || got == nil || got.Recurring != 5 {
		t.Fatalf("settled %+v, %v", got, err)
	}
	for _, table := range []string{"patch_schedules", "playbooks", "scheduled_actions", "reports", "yara_schedules"} {
		var next time.Time
		if err := st.pool.QueryRow(ctx, `SELECT next_run_at FROM `+table+` WHERE id = 'z1'`).Scan(&next); err != nil {
			t.Fatal(err)
		}
		if local := next.In(zone); local.Format("15:04") != "22:00" || !next.After(time.Now()) || time.Until(next) > 25*time.Hour {
			t.Errorf("%s: next run %v", table, local)
		}
	}
}
