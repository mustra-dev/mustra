package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestTrimYaraJob(t *testing.T) {
	plain := proto.YaraRuleSpec{ID: "1", Name: "plain", Source: `rule plain { strings: $a = "base64 or xor" condition: $a }`}
	xor := proto.YaraRuleSpec{ID: "2", Name: "hidden", Source: `rule hidden { strings: $a = "evil" xor(1-9) condition: $a }`}
	b64 := proto.YaraRuleSpec{ID: "3", Name: "encoded", Source: `rule encoded { strings: $a = "evil" base64wide condition: $a }`}
	loop := proto.YaraRuleSpec{ID: "4", Name: "looping", Source: `rule looping { strings: $a = "evil" condition: for all of them : ( # > 1 ) }`}
	module := proto.YaraRuleSpec{ID: "5", Name: "header", Source: `import "pe" rule header { condition: pe.is_pe }`}
	signed := proto.YaraRuleSpec{ID: "6", Name: "signed", Source: `import "pe" rule signed { condition: pe.is_signed }`}
	for _, c := range []struct {
		name            string
		level           int
		windows         bool
		rules           []proto.YaraRuleSpec
		paths           []string
		wantRules, want []string
		note            string
	}{
		{"a current agent gets all of it", 4, false, []proto.YaraRuleSpec{plain, xor, loop, module, signed}, []string{"/srv/**"},
			[]string{"plain", "hidden", "looping", "header", "signed"}, []string{"/srv/**"}, ""},
		{"a 1.11 or 1.12 agent", 3, false, []proto.YaraRuleSpec{loop, module, signed}, []string{"/srv/**"}, []string{"looping", "header"}, []string{"/srv/**"},
			"not scanned, needs agent 1.13.0: rules using a program's signatures, rich header or delayed imports, or elf.import_md5: signed"},
		{"a 1.10 agent", 2, false, []proto.YaraRuleSpec{plain, xor, loop, module}, []string{"/srv/**"}, []string{"plain", "hidden"}, []string{"/srv/**"},
			"not scanned, needs agent 1.11.0: rules using loops, modules, other rules or newer operators: looping, header"},
		{"both gaps", 0, false, []proto.YaraRuleSpec{plain, xor, loop}, []string{"/tmp"}, []string{"plain"}, []string{"/tmp"},
			"not scanned, needs agent 1.10.0: rules using xor or base64: hidden. not scanned, needs agent 1.11.0: rules using loops, modules, other rules or newer operators: looping"},
		{"an older one, nothing new asked", 0, false, []proto.YaraRuleSpec{plain}, []string{"/srv/*"}, []string{"plain"}, []string{"/srv/*"}, ""},
		{"an older one", 0, false, []proto.YaraRuleSpec{plain, xor, b64}, []string{"/tmp", "/srv/**"}, []string{"plain"}, []string{"/tmp"},
			"not scanned, needs agent 1.10.0: rules using xor or base64: hidden, encoded; paths using **: /srv/**"},
		{"Windows", 0, true, []proto.YaraRuleSpec{plain}, []string{"/srv/**", `C:\a`, `C:\b\**`}, []string{"plain"}, []string{`C:\a`},
			`not scanned, needs agent 1.10.0: paths using **: C:\b\**`},
		{"only the other platform's pattern", 0, false, []proto.YaraRuleSpec{plain}, []string{"/tmp", `C:\b\**`}, []string{"plain"}, []string{"/tmp", `C:\b\**`}, ""},
		{"nothing left", 0, false, []proto.YaraRuleSpec{xor}, []string{"/tmp"}, nil, []string{"/tmp"},
			"not scanned, needs agent 1.10.0: rules using xor or base64: hidden"},
	} {
		job := proto.YaraScanJob{Rules: c.rules, Paths: c.paths}
		note := trimYaraJob(&job, c.level, c.windows)
		var names []string
		for _, r := range job.Rules {
			names = append(names, r.Name)
		}
		if note != c.note || !slices.Equal(names, c.wantRules) || !slices.Equal(job.Paths, c.want) {
			t.Errorf("%s: rules %v paths %v note %q", c.name, names, job.Paths, note)
		}
	}
}

// An agent too old for a rule or a pattern says so in the scan's record: it
// is never sent the part it cannot do, and never recorded as having done it.
func TestYaraScanSaysWhatAnOldAgentCannotDo(t *testing.T) {
	f := newMCPFixture(t)
	agents := &yaraAgents{quarantineAgent: quarantineAgent{reply: func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: true, Output: "started"}, nil
	}}}
	f.s.agentRequest = agents.request
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	plain := f.yaraRule()
	xor, _, err := f.st.SaveDetectionRule(f.ctx, store.DetectionRule{ID: idgen.New("drule-"), Kind: "yara", Name: "hidden" + plain.Name,
		Source: "rule hidden" + plain.Name + ` { strings: $a = "evil" xor condition: $a }`, Severity: "critical", Tags: []string{}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, xor.ID) })
	current := f.online("current")
	if err := f.st.RecordFacts(f.ctx, proto.Facts{AgentID: current, Hostname: "current", OS: "linux", Settings: &proto.AgentSettings{YaraLevel: 2}}); err != nil {
		t.Fatal(err)
	}
	scan := func(agentID string, rules []string, paths ...string) store.YaraScan {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"agent_ids": []string{agentID}, "rule_ids": rules, "paths": paths})
		w := f.route(user, "POST /api/hunt/rules/scan", "", string(body))
		var out yaraScanResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Scans) != 1 {
			t.Fatalf("scan: %d %s", w.Code, w.Body)
		}
		stored, err := f.st.GetYaraScan(f.ctx, out.Scans[0].ID)
		if err != nil || stored == nil || stored.LeftOut != out.Scans[0].LeftOut || stored.Status != out.Scans[0].Status {
			t.Fatalf("stored %+v %v, answered %+v", stored, err, out.Scans[0])
		}
		return *stored
	}
	both := []string{plain.ID, xor.ID}
	if sc := scan(current, both, "/srv/**"); sc.LeftOut != "" || len(sc.RuleIDs) != 2 || sc.Status == "failed" {
		t.Errorf("a current agent: %+v", sc)
	}
	agents.take()
	sc := scan(f.agent, both, "/tmp", "/srv/**")
	if sc.Status == "failed" || !strings.Contains(sc.LeftOut, xor.Name) || !strings.Contains(sc.LeftOut, "/srv/**") ||
		!slices.Equal(sc.RuleIDs, []string{plain.ID}) || !slices.Equal(sc.Paths, []string{"/tmp"}) {
		t.Errorf("an older agent: %+v", sc)
	}
	if !reached(agents.take(), f.agent) {
		t.Error("the part it can do was not sent")
	}
	sc = scan(f.agent, []string{xor.ID}, "/tmp")
	if sc.Status != "failed" || !strings.Contains(sc.Error, "needs agent 1.10.0") || sc.FinishedAt == nil {
		t.Errorf("nothing it can do: %+v", sc)
	}
	if len(agents.take()) != 0 {
		t.Error("a scan with nothing in it was sent")
	}
	w := f.route(user, "POST /api/hunt/rules/scan", "", `{"agent_ids":["`+current+`"],"rule_ids":["`+plain.ID+`"],"paths":["/srv/a**"]}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("a ** within a name: %d %s", w.Code, w.Body)
	}
}
