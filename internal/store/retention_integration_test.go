package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

func openRetentionTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to disposable Postgres")
	}
	s, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func (s *Store) testExec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := s.pool.Exec(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func (s *Store) testExists(t *testing.T, table, column, id string) bool {
	t.Helper()
	var ok bool
	if err := s.pool.QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM `+table+` WHERE `+column+` = $1)`, id).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestPruneKeepsWhatIsStillNeeded(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	old, before := time.Now().Add(-60*24*time.Hour), time.Now().Add(-30*24*time.Hour)

	done, running := idgen.New("rep-"), idgen.New("rep-")
	s.testExec(t, `INSERT INTO device_replacements (id, old_agent_id, new_agent_id, created_at, finished_at) VALUES ($1,'a','b',$3,$3), ($2,'a','b',$3,NULL)`, done, running, old)
	if _, err := s.PruneDeviceReplacements(ctx, before); err != nil {
		t.Fatal(err)
	}
	if s.testExists(t, "device_replacements", "id", done) || !s.testExists(t, "device_replacements", "id", running) {
		t.Error("replacement jobs: want the finished one gone and the running one kept")
	}

	machine := idgen.New("pm-")
	first, last := idgen.New("pi-"), idgen.New("pi-")
	for i, id := range []string{first, last} {
		at := old.Add(time.Duration(i) * time.Hour)
		s.testExec(t, `INSERT INTO provisioning_installs (id, machine_id, mac, answer_token_hash, status_token_hash, answer_expires_at, status_expires_at, status, created_at, updated_at)
			VALUES ($1,$2,'02:00:00:00:00:01',$1,$1,$3,$3,'installed',$3,$3)`, id, machine, at)
	}
	if _, err := s.PruneProvisioningInstalls(ctx, before); err != nil {
		t.Fatal(err)
	}
	if s.testExists(t, "provisioning_installs", "id", first) || !s.testExists(t, "provisioning_installs", "id", last) {
		t.Error("installs: want the machine's older one gone and its newest kept")
	}
}

// A device goes once its survey has looked again and not found it, not
// merely because time passed with nobody looking.
func TestPruneSurveyDevices(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	old := time.Now().Add(-60 * 24 * time.Hour)
	for _, c := range []struct {
		name, runStatus string // the survey's run since the device was seen
		deleted         bool
		seen            time.Time
		kept            bool
		set             string // what somebody chose for it
	}{
		{"looked for and not found", "succeeded", false, old, false, ""},
		{"survey paused since", "", false, old, true, ""},
		{"the only run since was cut short", "timed_out", false, old, true, ""},
		{"seen lately", "succeeded", false, time.Now().Add(-time.Hour), true, ""},
		{"survey deleted", "", true, old, false, ""},
		{"labelled", "succeeded", false, old, true, "label = 'Lobby printer'"},
		{"ignored, and its survey deleted", "", true, old, true, "ignored = true"},
	} {
		survey, key := idgen.New("nsv-"), idgen.New("mac-")
		if !c.deleted {
			if err := s.SaveNetworkSurvey(ctx, NetworkSurvey{ID: survey, Name: survey, AgentIDs: []string{"agt-a"}, Subnets: []string{"10.40.7.0/24"}, Protocols: []string{"snmp"}}); err != nil {
				t.Fatal(err)
			}
			defer s.DeleteNetworkSurvey(ctx, survey) //nolint:errcheck // cleanup
		}
		if c.runStatus != "" {
			s.testExec(t, `INSERT INTO network_survey_runs (id, survey_id, agent_id, status, started_at) VALUES ($1,$2,'agt-a',$3,now() - interval '1 minute')`,
				idgen.New("nsr-"), survey, c.runStatus)
		}
		s.testExec(t, `INSERT INTO network_survey_devices (key, survey_id, first_seen, last_seen) VALUES ($1,$2,$3,$3)`, key, survey, c.seen)
		if c.set != "" {
			s.testExec(t, `UPDATE network_survey_devices SET `+c.set+` WHERE key = $1`, key)
		}
		if _, err := s.PruneNetworkSurveyDevices(ctx, time.Now().Add(-30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := s.testExists(t, "network_survey_devices", "key", key); got != c.kept {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.kept)
		}
		s.testExec(t, `DELETE FROM network_survey_devices WHERE key = $1`, key)
	}
}

// The changes an integrity snapshot holds, its watch baseline and the
// snapshot itself are stored all or none.
func TestIntegritySnapshotIsStoredWhole(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	agent := idgen.New("agt-is-")
	if err := s.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "is-01", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(ctx, agent) })
	at := time.Now()
	record := func(streamAt time.Time, hash, kind string) (bool, error) {
		data, _ := json.Marshal([]proto.IntegrityFile{{Path: "/etc/app.conf", Hash: hash}})
		return s.RecordIntegritySnapshot(ctx, agent, streamAt, streamAt, data, IntegrityUpdate{
			Changes:  []IntegrityChange{{Path: "/etc/app.conf", Kind: "modified", What: kind, Now: hash}},
			Baseline: &WatchBaseline{Revision: hash, Roots: []string{"/etc"}}})
	}
	state := func() (hash, revision string, changes int) {
		if rec, err := s.GetSensorData(ctx, agent, string(proto.SensorIntegrity)); err != nil {
			t.Fatal(err)
		} else if rec != nil {
			var files []proto.IntegrityFile
			_ = json.Unmarshal(rec.Data, &files)
			hash = files[0].Hash
		}
		revision, _, err := s.GetWatchBaseline(ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM integrity_changes WHERE agent_id = $1`, agent).Scan(&changes); err != nil {
			t.Fatal(err)
		}
		return hash, revision, changes
	}
	if stored, err := record(at, "a", "contents"); err != nil || !stored {
		t.Fatalf("first: %v %v", stored, err)
	}
	// Postgres refuses a NUL in text: the last write of the three fails.
	if _, err := record(at.Add(time.Second), "b", "con\x00tents"); err == nil {
		t.Fatal("a change Postgres cannot store was accepted")
	}
	if h, r, n := state(); h != "a" || r != "a" || n != 1 {
		t.Errorf("after a failure: snapshot %q, baseline %q, %d changes; want the first one's", h, r, n)
	}
	if stored, err := record(at.Add(-time.Second), "c", "contents"); err != nil || stored {
		t.Errorf("a late snapshot: stored %v, %v", stored, err)
	}
	if h, r, n := state(); h != "a" || r != "a" || n != 1 {
		t.Errorf("after a late snapshot: snapshot %q, baseline %q, %d changes", h, r, n)
	}
}

// What the history limit deletes, and the old records something still needs.
func TestPruneHistory(t *testing.T) {
	s := ownDatabase(t)
	ctx := context.Background()
	s.testExec(t, `INSERT INTO agents (agent_id, hostname, os, arch, site) VALUES ('a1','web1','linux','amd64','')`)
	s.testExec(t, `INSERT INTO software_packages (id, name) VALUES ('p1','tool')`)
	s.testExec(t, `INSERT INTO deploy_revisions (id, package_id, label, definition, created_by) VALUES ('r1','p1','1','{}','x')`)
	s.testExec(t, `INSERT INTO mdm_devices (udid) VALUES ('mac1')`)
	s.testExec(t, `INSERT INTO network_surveys (id, name) VALUES ('sv1','office')`)
	s.testExec(t, `INSERT INTO question_history (id, text, asked_at) VALUES ('old','q',now() - interval '40 days'), ('new','q',now())`)
	s.testExec(t, `INSERT INTO playbook_runs (id, started_at, finished_at) VALUES
		('old', now() - interval '40 days', now() - interval '40 days'),
		('recent', now() - interval '40 days', now()), ('open', now() - interval '40 days', NULL)`)
	s.testExec(t, `INSERT INTO playbook_step_results (run_id, agent_id, step_index) VALUES ('old','a1',0), ('open','a1',0)`)

	s.testExec(t, `INSERT INTO patch_job_runs (id, target_desc, started_at)
		SELECT r, 'all', now() - interval '40 days' FROM unnest(ARRAY['bare','done','job-open','job-held','job-recent','action-open','action-recent','ring','ring-software','ring-over','held','open']) r`)
	s.testExec(t, `INSERT INTO patch_job_runs (id, target_desc) VALUES ('new','all')`)
	s.testExec(t, `INSERT INTO deploy_jobs (id, run_id, agent_id, package_id, revision_id, job, status, updated_at) VALUES
		('j-done','done','a1','p1','r1','{}','succeeded',now() - interval '40 days'),
		('j-open','job-open','a1','p1','r1','{}','running',now() - interval '40 days'),
		('j-held','job-held','a1','p1','r1','{}','held',now() - interval '40 days'),
		('j-recent','job-recent','a1','p1','r1','{}','failed',now()),
		('j-alone','','a1','p1','r1','{}','failed',now() - interval '40 days'),
		('j-alone-open','','a1','p1','r1','{}','queued',now() - interval '40 days')`)
	s.testExec(t, `INSERT INTO agent_actions (id, agent_id, kind, run_id, finished_at) VALUES
		('a-done','a1','patch_apply','done',now() - interval '40 days'),
		('a-open','a1','patch_apply','action-open',NULL),
		('a-recent','a1','patch_apply','action-recent',now()),
		('a-ring','a1','patch_apply','ring',now() - interval '40 days'),
		('a-playbook','a1','patch_apply','open',now() - interval '40 days'),
		('a-alone','a1','reboot','',now() - interval '40 days'),
		('a-alone-open','a1','reboot','',NULL),
		('a-alone-new','a1','reboot','',now())`)
	s.testExec(t, `INSERT INTO ring_rollouts (id, kind, status, rings, params) VALUES
		('ro1','patch','halted','[{"run_id":"ring"},{}]','{}'),
		('ro2','software','running','[]','{"run_id":"ring-software"}'),
		('ro3','patch','completed','[{"run_id":"ring-over"}]','{}')`)
	s.testExec(t, `INSERT INTO patch_schedules (id, name, kind, held_run_id) VALUES ('ps1','nightly','daily','held')`)

	s.testExec(t, `INSERT INTO mdm_commands (uuid, udid, request_type, profile_id, params, payload, state, pin_sealed, created_at, finished_at)
		SELECT uuid, 'mac1', type, profile, params::jsonb, '', state, pin, now() - make_interval(days => age), CASE WHEN state = 'queued' THEN NULL ELSE now() - make_interval(days => age) END
		FROM (VALUES
		('info-1','DeviceInformation','','{}','acknowledged','',50), ('info-2','DeviceInformation','','{}','acknowledged','',40),
		('wifi-1','InstallProfile','wifi','{}','acknowledged','',60), ('wifi-2','InstallProfile','wifi','{}','acknowledged','',50),
		('wifi-3','InstallProfile','wifi','{}','error','',45), ('wifi-4','InstallProfile','wifi','{}','error','',44), ('wifi-5','InstallProfile','wifi','{}','cancelled','',43),
		('vpn-1','InstallProfile','vpn','{}','acknowledged','',60),
		('rm-a','RemoveProfile','','{"identifier":"a"}','acknowledged','',60), ('rm-b','RemoveProfile','','{"identifier":"b"}','acknowledged','',50),
		('lock-1','DeviceLock','','{}','acknowledged','sealed',60), ('lock-2','DeviceLock','','{}','acknowledged','',50),
		('wait-1','EraseDevice','','{}','queued','',60), ('wait-2','EraseDevice','','{}','queued','',50)) v(uuid, type, profile, params, state, pin, age)`)
	s.testExec(t, `INSERT INTO network_survey_runs (id, survey_id, agent_id, status, probes, subnets, started_at, finished_at)
		SELECT id, 'sv1', agent, status, probes, ARRAY[net], now() - make_interval(days => age), CASE WHEN status = 'running' THEN NULL ELSE now() - make_interval(days => age) END
		FROM (VALUES
		('s1','a1','succeeded',9,'n1',60), ('s2','a1','timed_out',9,'n1',50), ('s3','a1','failed',0,'n1',45), ('s4','a1','timed_out',0,'n1',44),
		('other-net','a1','succeeded',9,'n2',60), ('other-agent','a2','succeeded',9,'n1',60), ('going','a1','running',0,'n1',60)) v(id, agent, status, probes, net, age)`)

	before := time.Now().Add(-30 * 24 * time.Hour)
	prune := func() {
		t.Helper()
		for what, f := range map[string]func(context.Context, time.Time) (int64, error){
			"questions": s.PruneQuestionHistory, "playbooks": s.PrunePlaybookRuns, "mdm": s.PruneMDMCommands,
			"surveys": s.PruneNetworkSurveyRuns, "deployments": s.PruneDeploymentRuns,
		} {
			if _, err := f(ctx, before); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		}
	}
	prune()
	prune() // what the first one left is left again
	for _, c := range []struct{ table, id, want string }{
		{"question_history", "id", "new"},
		{"playbook_runs", "id", "open recent"},
		{"playbook_step_results", "run_id", "open"},
		{"patch_job_runs", "id", "action-open action-recent held job-held job-open job-recent new open ring ring-software"},
		{"deploy_jobs", "id", "j-alone-open j-held j-open j-recent"},
		{"agent_actions", "id", "a-alone-new a-alone-open a-open a-playbook a-recent a-ring"},
		{"mdm_commands", "uuid", "info-2 lock-1 lock-2 rm-a rm-b vpn-1 wait-1 wait-2 wifi-2 wifi-4"},
		{"network_survey_runs", "id", "going other-agent other-net s2"},
	} {
		var have string
		if err := s.pool.QueryRow(ctx, `SELECT coalesce(string_agg(`+c.id+`, ' ' ORDER BY `+c.id+` COLLATE "C"), '') FROM `+c.table).Scan(&have); err != nil || have != c.want {
			t.Errorf("%s:\n have %s %v\n want %s", c.table, have, err, c.want)
		}
	}
}

// More runs than one transaction takes all go in one clean-up.
func TestPruneDeploymentRunsInBatches(t *testing.T) {
	s := ownDatabase(t)
	s.testExec(t, `INSERT INTO patch_job_runs (id, target_desc, started_at) SELECT 'r' || n, 'all', now() - interval '40 days' FROM generate_series(1, 1200) n`)
	if n, err := s.PruneDeploymentRuns(context.Background(), time.Now().Add(-30*24*time.Hour)); err != nil || n != 1200 {
		t.Errorf("deleted %d %v, want 1200", n, err)
	}
}

// The clean-up waits until there is a day's worth, so its own entries do not
// become most of the log.
func TestPruneAuditEventsOnceADay(t *testing.T) {
	s := ownDatabase(t)
	ctx := context.Background()
	before := time.Now().Add(-100 * 24 * time.Hour)
	s.testExec(t, `INSERT INTO audit_events (action, actor, at) VALUES ('x','half a day over',$1), ('x','new',now())`, before.Add(-12*time.Hour))
	if n, err := s.PruneAuditEvents(ctx, before); err != nil || n != 0 {
		t.Errorf("half a day over: deleted %d %v", n, err)
	}
	s.testExec(t, `INSERT INTO audit_events (action, actor, at) VALUES ('x','two days over',$1)`, before.Add(-48*time.Hour))
	if n, err := s.PruneAuditEvents(ctx, before); err != nil || n != 2 {
		t.Errorf("two days over: deleted %d %v, want both old ones", n, err)
	}
	if !s.testExists(t, "audit_events", "actor", "new") {
		t.Error("a new entry was deleted")
	}
}
