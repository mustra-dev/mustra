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
