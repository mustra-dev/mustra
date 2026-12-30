package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// The gate and the handler read the same body, so a request that the two
// could read differently must not reach the handler.
func TestGateReadsTheBodyAsTheHandlerDoes(t *testing.T) {
	f := newRightsFixture(t)
	const criticality = "POST /api/risk/criticality"
	level := func() string {
		all, err := f.st.ListCriticality(f.ctx)
		f.must(err)
		return all[f.other]
	}
	before := level()
	f.refused("another spelling of the field", criticality, `{"Agent_ID":"`+f.other+`","level":"critical"}`)
	for what, body := range map[string]string{
		"the field twice":            `{"agent_id":"` + f.other + `","agent_id":"` + f.mine + `","AGENT_ID":"` + f.other + `","level":"critical"}`,
		"the field in two spellings": `{"AGENT_ID":"` + f.other + `","agent_id":"` + f.mine + `","level":"critical"}`,
		"a null after it":            `{"Agent_id":"` + f.other + `","agent_id":null,"level":"critical"}`,
		"more after the object":      `{"agent_id":"` + f.other + `","level":"critical"} {}`,
		"something else after it":    `{"agent_id":"` + f.other + `","level":"critical"} x`,
	} {
		if w := f.send(criticality, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %q, want 400", what, w.Code, w.Body)
		}
	}
	if got := level(); got != before {
		t.Errorf("the other endpoint's criticality went from %q to %q", before, got)
	}
	f.allowed("my own", criticality, `{"agent_id":"`+f.mine+`","level":"critical"}`+"\n")

	settings := `"name":"parse","settings":[{"name":"x","rules":["c:true"],"remediate_linux":"true"}]`
	if w := f.send("POST /api/enforce/policies", `{"group_id":"`+f.mineGroup+`","GROUP_ID":"",`+settings+`}`); w.Code != http.StatusBadRequest {
		t.Errorf("a policy with two groups: %d %q, want 400", w.Code, w.Body)
	}
}

// A handler that ignored a body it could not read acted on the whole fleet
// while the gate had read one endpoint from it.
func TestUnreadableTargetListsAreRefused(t *testing.T) {
	f := newRightsFixture(t)
	rule := f.revealRule(f.bothGroup)
	for _, c := range []struct{ pattern, body, id string }{
		{"POST /api/compliance/scan", `{"agent_ids":"` + f.mine + `"}`, ""},
		{"POST /api/reveal/rules/{id}/run", `{"agent_ids":"` + f.mine + `"}`, rule.ID},
	} {
		if w := f.send(c.pattern, c.body, "id", c.id); w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
			t.Errorf("%s %s: %d %.200q, want it refused", c.pattern, c.body, w.Code, w.Body)
		}
	}
}

// A benchmark scan of the fleet by somebody limited to a group scans the
// endpoints of that group.
func TestFleetBenchmarkScanIsNarrowed(t *testing.T) {
	f := newRightsFixture(t)
	g := f.s.gatedRoutes["POST /api/compliance/scan"]
	var got scanBenchmarksRequest
	next := g.next
	g.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewDecoder(r.Body).Decode(&got) })
	defer func() { g.next = next }()
	f.allowed("scan the fleet", "POST /api/compliance/scan", `{}`)
	if len(got.AgentIDs) != 1 || got.AgentIDs[0] != f.mine {
		t.Errorf("the handler was given %v, want only %s", got.AgentIDs, f.mine)
	}
}

func TestBodyStringsMatchesNamesAsDecodingDoes(t *testing.T) {
	for body, want := range map[string]string{
		`{"agent_ids":["a","b"]}`:      "a,b",
		`{"AGENT_IDS":["a"]}`:          "a",
		"{\"agent_id\u017f\":[\"a\"]}": "a",
		`{"agent-ids":["a"]}`:          "",
		`{"agent_ids":"a"}`:            "a",
		`[]`:                           "",
		``:                             "",
	} {
		var decoded struct {
			AgentIDs any `json:"agent_ids"`
		}
		_ = json.Unmarshal([]byte(body), &decoded)
		if got := strings.Join(bodyStrings([]byte(body), "agent_ids"), ","); got != want || (decoded.AgentIDs != nil) != (want != "") {
			t.Errorf("%s: read %q, want %q (decoding sees %v)", body, got, want, decoded.AgentIDs)
		}
	}
	for body, ok := range map[string]bool{
		"": true, " \n": true, `{}`: true, `{"a":1}` + "\n": true, `[1] x`: true, `{"a":`: true,
		`{"a":{"b":1,"b":2}}`: true, `{"a":1} {}`: false, `{"a":1}x`: false, `{"a":1,"a":1}`: false,
		`{"a":1,"A":1}`: false, "{\"ids\":1,\"id\u017f\":1}": false,
	} {
		if err := checkGatedBody([]byte(body)); (err == nil) != ok {
			t.Errorf("%q: %v, want accepted %v", body, err, ok)
		}
	}
}
