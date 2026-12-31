package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Acknowledging takes a finding out of the open list, so the audit log says
// who did it, to what, and where.
func TestAcknowledgingIsAudited(t *testing.T) {
	f := newLeftOutFixture(t)
	name := "audit " + f.tag
	ioc := f.create("/api/hunt/iocs", `{"name":"`+name+`","kind":"process_name","value":"p`+f.tag+`"}`)
	finding := idgen.New("iocf-")
	if _, err := f.st.RecordIOCFinding(f.ctx, store.IOCFinding{ID: finding, IOCID: ioc, AgentID: f.agent, MatchedValue: "p" + f.tag}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", `{"acknowledged":false}`} {
		if rec := f.call(f.root, "POST", "/api/hunt/findings/"+finding+"/ack", body); rec.Code != http.StatusNoContent {
			t.Fatalf("ack %q: %d %s", body, rec.Code, rec.Body)
		}
	}
	got := f.audited("hunt.ioc.acknowledge", name)
	if len(got) != 2 {
		t.Fatalf("%d entries for an acknowledged and reopened indicator finding, want 2", len(got))
	}
	for i, want := range []string{`"acknowledged":false`, `"acknowledged":true`} {
		if e := got[i]; e.Actor != "root" || e.AgentID != f.agent || !strings.Contains(e.Detail, want) || !strings.Contains(e.Detail, "p"+f.tag) {
			t.Errorf("entry %d: %+v, want %s", i, e, want)
		}
	}
	if rec := f.call(f.root, "POST", "/api/hunt/findings/iocf-none/ack", ""); rec.Code != http.StatusNotFound {
		t.Errorf("a finding that does not exist: %d %s", rec.Code, rec.Body)
	}

	path, at := "/etc/audit-"+f.tag, time.Now().UTC()
	if _, err := f.st.RecordIntegritySnapshot(f.ctx, f.agent, at, at, []byte(`{}`), store.IntegrityUpdate{
		Changes: []store.IntegrityChange{{Path: path, Kind: "modified"}}}); err != nil {
		t.Fatal(err)
	}
	rows, err := f.st.ListIntegrityChanges(f.ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	id := ""
	for _, c := range rows {
		if c.Path == path {
			id = c.ID
		}
	}
	// The second one changes nothing, so it is no event.
	for range 2 {
		if rec := f.call(f.root, "POST", "/api/integrity/changes/"+id+"/ack", ""); rec.Code != http.StatusOK {
			t.Fatalf("ack a change: %d %s", rec.Code, rec.Body)
		}
	}
	if got := f.audited("integrity.acknowledge", path); len(got) != 1 || got[0].Actor != "root" || got[0].AgentID != f.agent {
		t.Errorf("entries for an acknowledged change: %+v", got)
	}
}

func TestDeletingACustomSensorIsAuditedByName(t *testing.T) {
	f := newLeftOutFixture(t)
	name := "sensor " + f.tag
	id := f.customSensor(name)
	for range 2 {
		if rec := f.call(f.root, "DELETE", "/api/sensors/custom/"+id, ""); rec.Code != http.StatusNoContent {
			t.Fatalf("delete: %d %s", rec.Code, rec.Body)
		}
	}
	// Deleting it again deletes nothing, so it is no event.
	if got := f.audited("sensors.custom.delete", id); len(got) != 1 || got[0].Target != name {
		t.Errorf("entries: %+v, want one with the name", got)
	}
}

// customSensor stores one the way the route does, which needs the script
// checker to be running.
func (f *leftOutFixture) customSensor(name string) string {
	f.t.Helper()
	c, err := f.st.UpsertCustomSensor(f.ctx, store.CustomSensor{ID: idgen.New("csn-"), Name: name, Description: "d", Commands: map[string]string{"linux": "echo hi"},
		Platforms: map[string]proto.SensorPlatform{"linux": {Language: "shell"}}, IntervalSeconds: 900, TimeoutSeconds: 45, MaxAgeSeconds: 3600, Enabled: false, CreatedBy: "test"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { f.call(f.root, "DELETE", "/api/sensors/custom/"+c.ID, "") })
	return c.ID
}

// scriptChecker answers for the script tools that everything is fine.
func (f *leftOutFixture) scriptChecker() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"diagnostics":{"linux":[]}}`))
	}))
	f.t.Cleanup(srv.Close)
	f.s.cfg.ScriptToolsURL = srv.URL
}

// The console's own way to save: an indicator and a sensor are also updated
// by a POST that names them.
func TestAPostThatNamesARecordKeepsWhatItLeavesOut(t *testing.T) {
	f := newLeftOutFixture(t)
	f.scriptChecker()
	ioc := f.create("/api/hunt/iocs", `{"name":"post `+f.tag+`","kind":"process_name","value":"p`+f.tag+`","severity":"critical","source":"s"}`)
	for route, id := range map[string]string{"POST /api/hunt/iocs": ioc, "POST /api/sensors/custom": f.customSensor("post " + f.tag)} {
		want := f.kept(route, id)
		want["description"] = "other"
		if rec := f.call(f.root, "POST", strings.TrimPrefix(route, "POST "), `{"id":"`+id+`","description":"other"}`); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", route, rec.Code, rec.Body)
		}
		if got := f.kept(route, id); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v\nwant %v", route, got, want)
		}
	}
	// Switching it off is still a matter of saying so.
	f.save(f.root, "/api/hunt/iocs/"+ioc, `{"enabled":false}`, http.StatusOK)
	if now, err := f.st.GetIOC(f.ctx, ioc); err != nil || now.Enabled || now.Severity != "critical" {
		t.Errorf("switched off: %+v %v", now, err)
	}
}

// Evidence kept until someone deletes it must not go because the setting
// could not be read for a moment.
func TestEvidenceIsNotExpiredWhenItsRetentionCannotBeRead(t *testing.T) {
	f := newLeftOutFixture(t)
	t.Setenv("MUSTRA_EVIDENCE_DIR", t.TempDir())
	t.Cleanup(f.resetSettings)
	f.save(f.root, "/api/evidence/settings", `{"retention_days":0}`, http.StatusOK)
	db, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(context.Background(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	id := idgen.New("ev-")
	run(`INSERT INTO evidence (id, agent_id, kind, requested_by, state, uploaded_at) VALUES ($1, $2, 'files', 'test', 'uploaded', now() - interval '5 years')`, id, f.agent)
	t.Cleanup(func() { run(`DELETE FROM evidence WHERE id = $1`, id) })
	state := func() (out string) {
		t.Helper()
		if err := db.QueryRow(f.ctx, `SELECT state FROM evidence WHERE id = $1`, id).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	run(`ALTER TABLE settings RENAME TO settings_away`)
	f.s.evidenceRetentionPass(f.ctx)
	run(`ALTER TABLE settings_away RENAME TO settings`)
	if got := state(); got != "uploaded" {
		t.Fatalf("evidence kept until deleted is now %q", got)
	}
	f.save(f.root, "/api/evidence/settings", `{"retention_days":30}`, http.StatusOK)
	f.s.evidenceRetentionPass(f.ctx)
	if got := state(); got != "expired" {
		t.Errorf("past a retention of 30 days it is %q", got)
	}
}
