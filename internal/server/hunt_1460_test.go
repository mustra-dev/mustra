package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// What an update leaves out stays as it is: renaming a dashboard or a report
// emptied it, and took the report off its schedule.
func TestSavingADashboardKeepsWhatIsLeftOut(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	id := idgen.New("db-")
	if err := st.UpsertDashboard(ctx, store.Dashboard{ID: id, Name: "Servers", Description: "for the wall", CreatedBy: "tester",
		Panels: json.RawMessage(`[{"id":"pn-1","title":"Endpoints","source":"endpoints","chart":"number"}]`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteDashboard(context.Background(), id) })
	put := func(body string) store.Dashboard {
		t.Helper()
		if w := callSave(s.handleSaveDashboard, "PUT", "/api/dashboards/"+id, id, body); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		d, err := st.GetDashboard(ctx, id)
		if err != nil || d == nil {
			t.Fatal(d, err)
		}
		return *d
	}
	if d := put(`{"name":"Web servers"}`); d.Name != "Web servers" || d.Description != "for the wall" || d.PanelCount != 1 {
		t.Errorf("renamed: %+v", d)
	}
	if d := put(`{"name":"Web servers","description":"","panels":[]}`); d.Description != "" || d.PanelCount != 0 {
		t.Errorf("emptied on purpose: %+v", d)
	}
}

func TestSavingAReportKeepsWhatIsLeftOut(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	const sections = `"sections":[{"title":"Endpoints","source":"endpoints"}]`
	w := callSave(s.handleSaveReport, "POST", "/api/reports", "", `{"name":"Weekly","description":"for Monday",`+sections+`,"schedule_kind":"weekly","time_of_day":"07:00","weekday":1,
		"destination":"email","target":"ops@example.com","email_template":{"subject":"Week"}}`)
	id := idIn(w.Body.Bytes())
	if w.Code != http.StatusOK || id == "" {
		t.Fatalf("created: %d %s", w.Code, w.Body)
	}
	t.Cleanup(func() { _ = st.DeleteReport(context.Background(), id) })
	put := func(body string) store.Report {
		t.Helper()
		if w := callSave(s.handleSaveReport, "PUT", "/api/reports/"+id, id, body); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		r, err := st.GetReport(ctx, id)
		if err != nil || r == nil {
			t.Fatal(r, err)
		}
		return *r
	}
	r := put(`{"name":"Weekly summary",` + sections + `}`)
	if r.Name != "Weekly summary" || r.Description != "for Monday" || r.ScheduleKind != "weekly" || r.TimeOfDay != "07:00" ||
		r.Weekday == nil || *r.Weekday != 1 || r.NextRunAt == nil || r.Destination != "email" || r.Target != "ops@example.com" || r.EmailTemplate.Subject != "Week" {
		t.Errorf("renamed: %+v", r)
	}
	if r = put(`{"name":"Weekly summary",` + sections + `,"time_of_day":"08:30"}`); r.TimeOfDay != "08:30" || r.ScheduleKind != "weekly" || r.Weekday == nil {
		t.Errorf("another time: %+v", r)
	}
	if r = put(`{"name":"Weekly summary",` + sections + `,"description":"","schedule_kind":"","destination":""}`); r.Description != "" || r.ScheduleKind != "" || r.NextRunAt != nil || r.Destination != "" || r.Target != "" {
		t.Errorf("cleared on purpose: %+v", r)
	}
	// Sections stay required: a report without any says nothing.
	if w := callSave(s.handleSaveReport, "PUT", "/api/reports/"+id, id, `{"name":"x"}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "section") {
		t.Errorf("no sections: %d %s", w.Code, w.Body)
	}
}

// A retired endpoint was reported as down for good, and one that was
// reinstalled as up and down at once: both rows carry the same name.
func TestTelemetryLeavesOutRetiredEndpoints(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	s := f.server()
	s.telemetry = newTelemetryHub()
	if err := f.st.SetAgentManaged(ctx, f.ids[0], false, "replaced"); err != nil {
		t.Fatal(err)
	}
	endpoints, err := s.telemetryEndpoints(ctx, telemetrySettings{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := endpoints[f.ids[0]]; ok {
		t.Error("a retired endpoint is still reported")
	}
	if _, ok := endpoints[f.ids[1]]; !ok {
		t.Error("one in use is not")
	}
}
