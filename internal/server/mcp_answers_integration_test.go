package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func (f *mcpFixture) ask(tool, args string, out any) string {
	f.t.Helper()
	res := f.call(auth.WithUser(context.Background(), f.requester), tool, args)
	text := toolText(res)
	if res["isError"] == true {
		return text
	}
	if err := json.Unmarshal([]byte(text), out); err != nil {
		f.t.Fatalf("%s: %v: %.200s", tool, err, text)
	}
	return ""
}

// No findings on an endpoint nothing was looked up for is not a clean bill of
// health, and an AI client reads it as one unless it is told.
func TestMCPVulnerabilitiesNameWhatWasNotLookedUp(t *testing.T) {
	f := newMCPFixture(t)
	looked := f.linuxHost("debian", "12")
	if err := f.st.RecordVulnScanStatus(f.ctx, store.VulnScanStatus{AgentID: looked}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ReplaceAgentVulnerabilities(f.ctx, looked, []store.AgentVulnerability{
		{AgentID: looked, PackageName: "a", PackageVersion: "1", VulnID: "X-1", Severity: "low", Suppressed: true, SuppressedReason: "Debian: unimportant"},
	}); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		Suppressed     int                 `json:"suppressed_by_distribution"`
		NotLookedUp    []unmatchedEndpoint `json:"not_looked_up"`
		NotLookedUpAll int                 `json:"not_looked_up_total"`
	}
	var one answer
	if e := f.ask("list_vulnerabilities", `{"agent_id":"`+f.agent+`"}`, &one); e != "" {
		t.Fatal(e)
	}
	if len(one.NotLookedUp) != 1 || one.NotLookedUp[0].AgentID != f.agent || one.NotLookedUp[0].Reason == "" || one.NotLookedUpAll != 1 {
		t.Errorf("never scanned endpoint: %+v", one)
	}
	if one.Suppressed != 0 {
		t.Errorf("another endpoint's %d suppressed findings counted here", one.Suppressed)
	}
	var clean answer
	if e := f.ask("list_vulnerabilities", `{"agent_id":"`+looked+`"}`, &clean); e != "" {
		t.Fatal(e)
	}
	if len(clean.NotLookedUp) != 0 || clean.Suppressed != 1 {
		t.Errorf("scanned endpoint: %+v", clean)
	}
	var fleet answer
	if e := f.ask("list_vulnerabilities", `{}`, &fleet); e != "" {
		t.Fatal(e)
	}
	if fleet.NotLookedUpAll < 1 || fleet.Suppressed < 1 || len(fleet.NotLookedUp) > 50 {
		t.Errorf("fleet: %+v", fleet)
	}
}

// "Nothing pending" for a hostname nobody has, or for an endpoint that never
// checked, reads as up to date.
func TestMCPPendingUpdatesSayWhatIsUnknown(t *testing.T) {
	f := newMCPFixture(t)
	var out struct {
		Endpoints    []mcpEndpointUpdates `json:"endpoints"`
		NeverChecked int                  `json:"never_checked"`
	}
	for _, args := range []string{`{"hostname":"no-such-host"}`, `{"agent_id":"agt-none"}`} {
		if e := f.ask("list_pending_updates", args, &out); !strings.Contains(e, "no endpoint matches") {
			t.Errorf("%s: %q %+v, want an error", args, e, out)
		}
	}
	if e := f.ask("list_pending_updates", `{"hostname":"`+strings.ToUpper(f.host)+`"}`, &out); e != "" {
		t.Fatal(e)
	}
	if len(out.Endpoints) != 0 || out.NeverChecked != 1 {
		t.Errorf("never checked: %+v", out)
	}
}

// A package published as a version keeps its platforms and parameters in the
// version, not in the package's own commands.
func TestMCPPackagesDescribePublishedVersions(t *testing.T) {
	f := newMCPFixture(t)
	name := idgen.New("mcppkg-")
	pkg, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: idgen.New("sw-"), Name: name, Kind: store.KindSoftware, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), pkg.ID) })
	script := &proto.DeployScript{Language: "shell", Source: "true"}
	action := func(param string) map[string]proto.DeployAction {
		return map[string]proto.DeployAction{"install": {Parameters: []proto.DeployParameter{{Name: param, Type: "string"}},
			Steps: []proto.DeployStep{{ID: "s", Name: "s", Script: script}}}}
	}
	rev, err := f.st.SaveDeployDraft(f.ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: pkg.ID, Label: "1", CreatedBy: "t", Definition: proto.DeployDefinition{Version: proto.DeployVersion,
		Parameters: []proto.DeployParameter{{Name: "channel", Type: "string"}},
		Variants: []proto.DeployVariant{
			{ID: "l", OS: "linux", Version: "1", Actions: action("prefix")},
			{ID: "l2", OS: "linux", Arch: []string{"arm64"}, Version: "1", Actions: action("prefix")},
			{ID: "m", OS: "darwin", Version: "1", Actions: action("prefix")},
		}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(f.ctx, *rev); err != nil {
		t.Fatal(err)
	}
	list := func() mcpPackageRow {
		t.Helper()
		var out struct{ Packages []mcpPackageRow }
		if e := f.ask("list_packages", `{"search":"`+name+`"}`, &out); e != "" || len(out.Packages) != 1 {
			t.Fatalf("%s %+v", e, out)
		}
		return out.Packages[0]
	}
	got := list()
	if !slices.Equal(got.Platforms, []string{"darwin", "linux"}) || !slices.Equal(got.Parameters, []string{"channel", "prefix"}) || !got.Published || got.Disabled {
		t.Errorf("%+v", got)
	}

	// Disabled, it cannot be deployed: say so, and do not file a request
	// that can only fail once somebody has approved it.
	now, err := f.st.GetSoftwarePackage(f.ctx, pkg.ID)
	if err != nil {
		t.Fatal(err)
	}
	now.Enabled = false
	if _, err := f.st.UpsertSoftwarePackage(f.ctx, *now); err != nil {
		t.Fatal(err)
	}
	if !list().Disabled {
		t.Error("a disabled package is listed as if it could be deployed")
	}
	if e := f.ask("request_package_deployment", `{"package":"`+pkg.ID+`","operation":"install","agent_ids":["`+f.agent+`"],"reason":"t"}`, &struct{}{}); !strings.Contains(e, "is disabled") {
		t.Errorf("request for a disabled package: %q", e)
	}
}

// The limit holds for the answer, not for each endpoint: a fleet with a few
// dozen updates each does not fit a model.
func TestMCPPendingUpdatesAreLimitedTogether(t *testing.T) {
	f := newMCPFixture(t)
	for range 55 {
		if err := f.st.UpsertSensorData(f.ctx, f.linuxHost("debian", "12"), "patches", time.Now(), []byte(`[{"name":"a"},{"name":"b"},{"name":"c"}]`)); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{4, 100} {
		var out mcpPendingUpdates
		if e := f.ask("list_pending_updates", fmt.Sprintf(`{"os":"linux","limit":%d}`, limit), &out); e != "" {
			t.Fatal(e)
		}
		listed := 0
		for _, e := range out.Endpoints {
			listed += len(e.Updates)
			if len(e.Updates) < e.Pending != e.Truncated {
				t.Errorf("limit %d: %d of %d updates, truncated %v", limit, len(e.Updates), e.Pending, e.Truncated)
			}
		}
		if listed != limit || len(out.Endpoints) > max(50, limit) || out.EndpointsTotal < 55 || out.TotalPending < 165 || !out.Truncated {
			t.Errorf("limit %d: %d updates of %d endpoints listed, %d endpoints and %d updates in all, truncated %v",
				limit, listed, len(out.Endpoints), out.EndpointsTotal, out.TotalPending, out.Truncated)
		}
	}
}

func TestMCPVulnerabilitiesWorstFirst(t *testing.T) {
	f := newMCPFixture(t)
	host := f.linuxHost("debian", "12")
	id := func(n int) string { return fmt.Sprintf("CVE-2098-%d", 5000+n) }
	var rows []store.AgentVulnerability
	for i, severity := range []string{"low", "critical", "", "medium", "high"} {
		rows = append(rows, store.AgentVulnerability{AgentID: host, PackageName: "p", PackageVersion: "1", VulnID: id(i), Severity: severity})
	}
	if err := f.st.ReplaceAgentVulnerabilities(f.ctx, host, rows); err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		``:                              "critical high medium low unknown",
		`,"limit":2`:                    "critical high",
		`,"severity":"unknown"`:         "unknown",
		`,"severity":"high","limit":10`: "high",
		`,"kev_only":true`:              "",
	} {
		var out mcpVulnerabilities
		if e := f.ask("list_vulnerabilities", `{"agent_id":"`+host+`"`+args+`}`, &out); e != "" {
			t.Fatal(e)
		}
		var got []string
		for _, v := range out.Findings {
			got = append(got, v.Severity)
		}
		if strings.Join(got, " ") != want || out.Truncated != (args == `,"limit":2`) || out.SeverityCounts["critical"] != 1 || len(out.Endpoints) != 1 {
			t.Errorf("%s: %v, want %s; %+v", args, got, want, out)
		}
	}
}
