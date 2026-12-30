package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An alert on a label the chart folds into "Other" sees that label's value,
// and an evaluation that fails in between neither announces a standing alert
// again nor loses the message that it cleared.
func TestDashboardAlertOnASmallSlice(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	site := idgen.New("site-")
	agents := 0
	register := func(arch string) string {
		t.Helper()
		agents++
		id := idgen.New("agt-")
		if err := f.st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: fmt.Sprintf("slice-%d", agents), OS: "linux", Arch: arch, Site: site}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
		return id
	}
	for i := range 13 {
		for range 2 {
			register(fmt.Sprintf("common%02d", i))
		}
	}
	rare := register("rare")

	panel := dashboardPanel{reportSection: reportSection{ID: "p1", Title: "Architectures", Source: string(sourceEndpoints),
		GroupBy: "arch", FilterColumn: "site", FilterValue: site}, Chart: "donut",
		Highlight: &panelThreshold{Op: "gte", Value: 1, Label: "rare"}}
	for _, chart := range []string{"donut", "bar", "stacked"} {
		p := panel
		p.Chart, p.SeriesBy = chart, "arch"
		d := s.evaluatePanel(ctx, "", p, nil, 0)
		if d.Error != "" || !d.Highlight {
			t.Errorf("%s: not highlighted: %+v", chart, d)
		}
		if len(d.Series) > 8 || len(d.Stacked) > 12 {
			t.Errorf("%s: draws %d slices and %d bars", chart, len(d.Series), len(d.Stacked))
		}
	}
	if got := thresholdValue(panelThreshold{Label: "Other"}, s.evaluatePanel(ctx, "", panel, nil, 0)); got != 13 {
		t.Errorf("the folded slice counts %v, want 13", got)
	}

	db, alert := idgen.New("db-"), idgen.New("al-")
	save := func(source string) {
		t.Helper()
		p := panel
		p.Source = source
		raw, _ := json.Marshal([]dashboardPanel{p})
		if err := f.st.UpsertDashboard(ctx, store.Dashboard{ID: db, Name: "slices", Panels: raw, CreatedBy: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	save(string(sourceEndpoints))
	t.Cleanup(func() { _ = f.st.DeleteDashboard(context.Background(), db) })
	if err := f.st.UpsertDashboardAlert(ctx, store.DashboardAlert{ID: alert, Name: "rare", DashboardID: db, PanelID: "p1",
		Condition: json.RawMessage(`{"op":"gte","value":1,"label":"rare"}`), Severity: "high", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	evaluate := func() []string {
		t.Helper()
		if _, err := s.guideAlerts(ctx); err != nil {
			t.Fatal(err)
		}
		sent := []string{}
		for {
			select {
			case ev := <-s.integrations().queue:
				if ev.Detail["alert_id"] == alert {
					sent = append(sent, ev.Title)
				}
			default:
				return sent
			}
		}
	}
	step := func(what string, want ...string) {
		t.Helper()
		if got := evaluate(); !slices.Equal(got, want) {
			t.Errorf("%s: sent %q, want %q", what, got, want)
		}
	}
	step("it starts to hold", "Alert: rare")
	save("no-such-source")
	step("the panel fails")
	save(string(sourceEndpoints))
	step("it still holds")
	save("no-such-source")
	step("the panel fails again")
	if err := f.st.DeleteAgent(ctx, rare); err != nil {
		t.Fatal(err)
	}
	save(string(sourceEndpoints))
	step("it cleared meanwhile", "Cleared: rare")
	step("nothing changed")
}
