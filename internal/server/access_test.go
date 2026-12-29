package server

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestAgentSetUnionsGroups(t *testing.T) {
	members := map[string]map[string]bool{
		"g1": {"a": true, "b": true},
		"g2": {"b": true, "c": true},
		"g3": {},
	}
	got := agentSet(members, []string{"g1", "g2"})
	if len(got) != 3 || !got["a"] || !got["b"] || !got["c"] {
		t.Fatalf("union: %v", got)
	}
	if len(agentSet(members, []string{"g3"})) != 0 {
		t.Fatal("an empty group contributes nothing")
	}
	if len(agentSet(members, []string{"missing"})) != 0 {
		t.Fatal("an unknown group must not panic or invent members")
	}
	// The distinction the whole feature rests on: no groups is not the same
	// as a group that matches nothing. Callers read nil as unrestricted.
	if len(agentSet(members, nil)) != 0 {
		t.Fatal("no groups selects nothing here; unrestricted is signalled by a nil map from the caller")
	}
}

func TestPolicyTouchesAnyCoveredEndpoint(t *testing.T) {
	covered := map[string]bool{"dc01": true, "dc02": true}
	if !policyTouches([]string{"laptop1", "laptop2", "dc01"}, covered) {
		t.Fatal("one covered endpoint among many must trigger the policy")
	}
	if policyTouches([]string{"laptop1", "laptop2"}, covered) {
		t.Fatal("no covered endpoint must not trigger it")
	}
	if policyTouches(nil, covered) {
		t.Fatal("an empty target list touches nothing")
	}
}

func TestValidModule(t *testing.T) {
	for _, m := range []string{"deploy", "patches", "playbooks", "shell", "enforce", "reveal", "discover"} {
		if !validModule(m) {
			t.Errorf("%q should be a module", m)
		}
	}
	for _, m := range []string{"", "Deploy", "everything", "integrity"} {
		if validModule(m) {
			t.Errorf("%q should not be a module", m)
		}
	}
}

// A replay registry entry has to exist for every module an approval policy
// will accept, or approving would park work nobody can resume.
func TestEveryGateableModuleHasAReplayHandler(t *testing.T) {
	s := &Server{}
	reg := s.replayable()
	for handler, module := range map[string]string{
		"software.deploy": "deploy", "patches.deploy": "patches", "playbooks.run": "playbooks",
	} {
		if reg[handler] == nil {
			t.Errorf("module %q is gateable but %q has no replay handler", module, handler)
		}
	}
}

// Surveys were part of Deploy: until Discover has a rule of its own, a rule
// written for Deploy must keep covering them.
func TestPolicyModuleFallsBackToItsParent(t *testing.T) {
	dep := store.ApprovalPolicy{Module: "deploy", Enabled: true}
	own := store.ApprovalPolicy{Module: "discover", Enabled: true}
	off := store.ApprovalPolicy{Module: "discover"}
	for _, c := range []struct {
		policies []store.ApprovalPolicy
		module   string
		want     string
	}{
		{nil, "discover", "deploy"},
		{[]store.ApprovalPolicy{dep, off}, "discover", "deploy"},
		{[]store.ApprovalPolicy{dep, own}, "discover", "discover"},
		{[]store.ApprovalPolicy{own}, "deploy", "deploy"},
		{[]store.ApprovalPolicy{dep}, "patches", "patches"},
	} {
		if got := policyModule(c.policies, c.module); got != c.want {
			t.Errorf("policyModule(%+v, %q) = %q, want %q", c.policies, c.module, got, c.want)
		}
	}
	for child, parent := range moduleParent {
		if !validModule(child) || !validModule(parent) || moduleParent[parent] != "" {
			t.Errorf("%q → %q: both must be modules, one level deep", child, parent)
		}
	}
}

func TestActionCeilingFallsBackToItsParent(t *testing.T) {
	s := &Server{}
	set := func(ags ...store.ActionGroup) {
		s.access.members = map[string]map[string]bool{"g1": {"a": true}, "g2": {"b": true}}
		s.access.actionGs, s.access.at = ags, time.Now()
	}
	deploy := store.ActionGroup{Module: "deploy", Enabled: true, GroupIDs: []string{"g1"}}
	discover := store.ActionGroup{Module: "discover", Enabled: true, GroupIDs: []string{"g2"}}
	check := func(module string, want map[string]bool) {
		t.Helper()
		got, err := s.actionCeiling(context.Background(), module)
		if err != nil || !maps.Equal(got, want) || (got == nil) != (want == nil) {
			t.Errorf("ceiling of %s = %v (%v), want %v", module, got, err, want)
		}
	}
	set()
	check("discover", nil)
	set(deploy)
	check("discover", map[string]bool{"a": true})
	check("patches", nil)
	set(deploy, discover)
	check("discover", map[string]bool{"b": true})
	check("deploy", map[string]bool{"a": true})
	set(discover)
	check("deploy", nil)
}

func TestCaptureWriterRecordsStatusAndBody(t *testing.T) {
	c := &captureWriter{header: nil}
	c.Write([]byte("hello"))
	if c.status != 200 || c.body.String() != "hello" {
		t.Fatalf("an unset status must default to 200: %d %q", c.status, c.body.String())
	}
	c2 := &captureWriter{}
	c2.WriteHeader(403)
	c2.Write([]byte("no"))
	if c2.status != 403 {
		t.Fatalf("explicit status must win: %d", c2.status)
	}
}

// Resolving group membership loads and decodes every endpoint's sensor data
// only when some group is matched by rules; static groups (and an install
// with no groups) must not pay for it on every endpoint action.
func TestAnyDynamicGroup(t *testing.T) {
	cases := []struct {
		groups []store.ComputerGroup
		want   bool
	}{
		{nil, false},
		{[]store.ComputerGroup{{Kind: "static"}}, false},
		{[]store.ComputerGroup{{Kind: "static"}, {Kind: "dynamic"}}, true},
		{[]store.ComputerGroup{{Kind: ""}}, true}, // anything not static is rule-matched, as accessSnapshot treats it
	}
	for _, c := range cases {
		if got := anyDynamicGroup(c.groups); got != c.want {
			t.Errorf("anyDynamicGroup(%+v) = %v, want %v", c.groups, got, c.want)
		}
	}
}
