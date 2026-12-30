package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// A "contains" rule that matched several apps took whichever came first out
// of a map, so the version and the state changed between requests.
func TestContainsDetectionIsTheSameOnEveryRequest(t *testing.T) {
	mac := store.AgentRecord{AgentID: "a", OS: "windows", Arch: "amd64"}
	pkg := store.SoftwarePackage{Kind: store.KindSoftware, Name: "Java", Version: "21.0.4", Detect: store.SoftwareDetect{AppName: "Java", Match: "contains"},
		Commands: map[string]store.SoftwareOps{"windows": {Install: "i", Update: "u", Remove: "r"}}}
	for name, c := range map[string]struct {
		apps         map[string]string
		found, state string
	}{
		"the newest":                {map[string]string{"java 8 update 411": "8.0.4110", "java 21": "21.0.4", "java 9": "9.0.1"}, "21.0.4", stateInstalled},
		"all older":                 {map[string]string{"java 8 update 411": "8.0.4110", "java 17": "17.0.2"}, "17.0.2", stateUpdateEligible},
		"the app of that name":      {map[string]string{"java": "17.0.2", "java helper": "99.1"}, "17.0.2", stateUpdateEligible},
		"one without a version":     {map[string]string{"java a": "", "java b": "21.0.4", "java c": ""}, "21.0.4", stateInstalled},
		"not ordered by themselves": {map[string]string{"java a": "9", "java b": "10", "java c": "1a", "java d": "x"}, "x", stateUpdateEligible},
	} {
		for range 60 {
			state, found, _ := evaluateApplicability(pkg, mac, agentApps{byName: c.apps}, nil)
			if found != c.found || state != c.state {
				t.Errorf("%s: %s %q, want %s %q", name, state, found, c.state, c.found)
				break
			}
		}
	}
	if got := matchInstalled(pkg.Detect, "", map[string]string{"java a": "", "java b": ""}); got != "installed" {
		t.Errorf("no version known: %q", got)
	}
}

// Two rows of one product, as after an update that keeps the old version:
// the endpoint has the version, in whatever order the rows come.
func TestInventoryDetectionTakesTheNewestRow(t *testing.T) {
	check := &proto.DeployCheck{Kind: "app", Name: "Tool"}
	pkg := store.SoftwarePackage{Kind: store.KindSoftware, DeployDefinition: &proto.DeployDefinition{Version: 1, Variants: []proto.DeployVariant{{
		ID: "v", OS: "windows", Version: "2.0", Detection: check, Actions: map[string]proto.DeployAction{"install": {}, "update": {}}}}}}
	for _, data := range []string{
		`[{"name":"Tool","version":"1.0"},{"name":"Tool","version":"2.0"}]`,
		`[{"name":"Tool","version":"2.0"},{"name":"Tool"},{"name":"Tool","version":"1.0"}]`,
	} {
		_, apps, err := parseAgentApps([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if state, found, _ := evaluateApplicability(pkg, store.AgentRecord{OS: "windows", Arch: "amd64"}, apps, nil); state != stateInstalled || found != "2.0" {
			t.Errorf("%s: %s %q", data, state, found)
		}
		if apps.byName["tool"] != "2.0" {
			t.Errorf("%s: by name %q", data, apps.byName["tool"])
		}
	}
}

func TestAgentActionsCountPastTheList(t *testing.T) {
	f := newMCPFixture(t)
	list := func() agentActionsResponse {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/agents/x/actions", nil)
		r.SetPathValue("id", f.agent)
		w := httptest.NewRecorder()
		f.s.handleAgentActions(w, r)
		var out agentActionsResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return out
	}
	before := list().Total
	if _, err := f.sql(t).Exec(f.ctx, `INSERT INTO agent_actions (id, agent_id, kind, summary, status, detail, requested_by)
		SELECT 'act-' || $1 || g, $1, 'patch_apply', 's', 'succeeded', '', 'me' FROM generate_series(1, 120) g`, f.agent); err != nil {
		t.Fatal(err)
	}
	if got := list(); len(got.Actions) != 100 || got.Total != before+120 {
		t.Errorf("%d listed, total %d, want 100 and %d", len(got.Actions), got.Total, before+120)
	}
}
