package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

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
