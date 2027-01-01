package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// A query for one value answers with a row for each value and how many
// endpoints gave it. Panels and reports counted those rows, so every slice was
// 1, and a computer group did not narrow them, as the rows name no endpoint.
func TestSavedQueryPanelsCountEndpointsAndKeepToGroups(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	site := idgen.New("site-")
	ids := map[string]string{}
	for host, os := range map[string]string{"l1": "linux", "l2": "linux", "l3": "linux", "w1": "windows"} {
		id := idgen.New("agt-")
		ids[host] = id
		if err := f.st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: host, OS: os, Arch: "amd64", Site: site}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
	}
	where, _ := json.Marshal([]groups.Rule{{Field: "site", Op: "equals", Value: site}})
	query := func(get ...string) string {
		t.Helper()
		q, err := f.st.UpsertSavedQuestion(ctx, store.SavedQuestion{ID: idgen.New("sq-"), Name: "q", Get: get, Where: where, MatchAll: true, CreatedBy: "test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteSavedQuestion(context.Background(), q.ID) })
		return q.ID
	}
	group := func(members ...string) string {
		t.Helper()
		g := store.ComputerGroup{ID: idgen.New("grp-"), Name: idgen.New("g-"), Kind: "static", MatchMode: "all", MemberIDs: members}
		if _, err := f.st.UpsertComputerGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _, _ = f.st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
		return g.ID
	}
	byOS, perHost := query("os"), query("hostname", "os")
	some, other := group(ids["l1"], ids["l2"], ids["w1"]), group(ids["l2"], ids["l3"])

	section := reportSection{Title: "OS", Source: "question", SavedQuestionID: byOS, GroupBy: "os"}
	slices := func(d panelData) string {
		out := []string{}
		for _, sp := range d.Series {
			out = append(out, sp.Label+"="+exactNumber(float64(sp.Value))+"/"+exactNumber(sp.Share))
		}
		return strings.Join(out, " ")
	}
	donut := dashboardPanel{reportSection: section, Chart: "donut", Highlight: &panelThreshold{Op: "gte", Value: 3, Label: "linux"}}
	d := s.evaluatePanel(ctx, "", donut, nil, 0)
	if got := slices(d); got != "Linux=3/75 Windows=1/25" || d.Total != 4 || d.Count != 4 || !d.Highlight {
		t.Errorf("donut: %q, %d of %d, highlighted %v %s", got, d.Count, d.Total, d.Highlight, d.Error)
	}
	stacked := donut
	stacked.Chart, stacked.SeriesBy = "stacked", "os"
	if d := s.evaluatePanel(ctx, "", stacked, nil, 0); len(d.Stacked) != 2 || d.Stacked[0].Total != 3 || d.Stacked[0].Parts[0].Value != 3 || d.Stacked[0].Parts[0].Share != 100 {
		t.Errorf("stacked: %+v %s", d.Stacked, d.Error)
	}
	if r := s.renderSection(ctx, section); len(r.Summary) != 2 || r.Summary[0].Count != 3 || r.Summary[0].Share != 75 {
		t.Errorf("report: %+v %s", r.Summary, r.Err)
	}

	donut.GroupIDs = []string{some}
	if got := slices(s.evaluatePanel(ctx, "", donut, nil, 0)); got != "Linux=2/66.66666666666667 Windows=1/33.333333333333336" {
		t.Errorf("one group: %q", got)
	}
	// The viewer's filter narrows the panel's own; panels of one view share
	// their reads, and must not share these.
	mctx := withExportMemo(ctx)
	for range 2 {
		if got := slices(s.evaluatePanel(mctx, "", donut, []string{other}, 0)); got != "Linux=1/100" {
			t.Errorf("both groups: %q", got)
		}
		if got := s.evaluatePanel(mctx, "", dashboardPanel{reportSection: reportSection{Source: "question", SavedQuestionID: perHost}, Chart: "number"}, []string{some}, 0); got.Count != 3 || got.Error != "" {
			t.Errorf("a row for each endpoint, in a group: %d %s", got.Count, got.Error)
		}
		if got := s.evaluatePanel(mctx, "", dashboardPanel{reportSection: reportSection{Source: "question", SavedQuestionID: perHost}, Chart: "number"}, nil, 0); got.Count != 4 {
			t.Errorf("without a group: %d", got.Count)
		}
	}
	if got := s.evaluatePanel(ctx, "", donut, []string{"grp-gone"}, 0); len(got.Series) != 0 {
		t.Errorf("a deleted group has no endpoints: %+v", got.Series)
	}
}
