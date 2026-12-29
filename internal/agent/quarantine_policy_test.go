package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// winState is the script's output with everything on, one profile in use
// and the given policy.
func winState(t *testing.T, current, allowDomain, policy, errs string) winFirewallState {
	t.Helper()
	p := func(name, allow string) string {
		return fmt.Sprintf(`{"Name":%q,"Enabled":"True","DefaultInboundAction":"Block","DefaultOutboundAction":"Block","AllowLocalFirewallRules":%q}`, name, allow)
	}
	s, err := parseWinFirewallState(fmt.Sprintf("\ufeff"+`{"Current":%s,"Profiles":[%s,%s,%s],"Policy":%s,"Blocks":8,"Errors":%s}`+"\r\n",
		current, p("Domain", allowDomain), p("Private", "NotConfigured"), p("Public", "True"), policy, errs))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWindowsFirewallPolicy(t *testing.T) {
	const domain, private, public = "1", "2", "4"
	for _, c := range []struct {
		name, current, allowDomain, policy, errs string
		blocked, note                            string
	}{
		{"no policy", domain, "True", `[]`, `[]`, "", ""},
		{"policy that allows local rules", domain, "True", `[{"Key":"DomainProfile","Merge":1,"EnableFirewall":1}]`, `[]`, "", ""},
		{"policy without these values", domain, "NotConfigured", `[{"Key":"DomainProfile","Merge":null,"EnableFirewall":null}]`, `[]`, "", ""},
		{"local rules ignored", domain, "True", `[{"Key":"DomainProfile","Merge":0,"EnableFirewall":1}]`, `[]`, "ignore local rules on the Domain profile", ""},
		{"ignored by the resultant policy only", domain, "False", `[]`, `[]`, "ignore local rules on the Domain profile", ""},
		{"firewall off", private, "True", `[{"Key":"PrivateProfile","Merge":null,"EnableFirewall":0}]`, `[]`, "turns the firewall off on the Private profile", ""},
		{"off by a StandardProfile policy", public, "True", `[{"Key":"StandardProfile","Merge":null,"EnableFirewall":0}]`, `[]`, "off on the Public profile", ""},
		{"StandardProfile is ignored beside the newer keys", public, "True", `[{"Key":"StandardProfile","Merge":null,"EnableFirewall":0},{"Key":"PrivateProfile","Merge":null,"EnableFirewall":null}]`, `[]`, "", ""},
		{"StandardProfile is not for the domain", domain, "True", `[{"Key":"StandardProfile","Merge":null,"EnableFirewall":0}]`, `[]`, "", "Private profile"},
		{"ignored on a profile not in use", public, "False", `[]`, `[]`, "", "Domain profile, which is not in use now"},
		{"two profiles in use", "5", "False", `[]`, `[]`, "Domain", ""},
		{"profiles in use unknown", "null", "False", `[]`, `["profiles in use: no COM"]`, "Domain", ""},
		{"policy unreadable", domain, "True", `null`, `["firewall policy: access denied"]`, "", "could not be fully checked (firewall policy: access denied)"},
	} {
		s := winState(t, c.current, c.allowDomain, c.policy, c.errs)
		note, err := s.check()
		if c.blocked == "" && (err != nil || !s.present()) {
			t.Errorf("%s: err %v, present %v", c.name, err, s.present())
		}
		if c.blocked != "" && (!errors.Is(err, errFirewallPolicy) || !strings.Contains(err.Error(), c.blocked) || s.present()) {
			t.Errorf("%s: err %v, present %v", c.name, err, s.present())
		}
		if (c.note == "") != (note == "") || !strings.Contains(note, c.note) {
			t.Errorf("%s: note %q", c.name, note)
		}
	}
	if _, err := parseWinFirewallState("New-Object : failed"); err == nil {
		t.Error("an error message was read as a state")
	}
}

func TestWindowsFirewallPresent(t *testing.T) {
	s := winState(t, "4", "True", `[]`, `[]`)
	s.Profiles[0].Enabled = "False"
	if !s.present() {
		t.Error("a profile not in use counts as a missing quarantine")
	}
	s.Profiles[2].DefaultOutboundAction = "Allow"
	if s.present() {
		t.Error("an opened profile was not noticed")
	}
	s = winState(t, "4", "True", `[]`, `[]`)
	if s.Blocks = 7; s.present() {
		t.Error("a removed block rule was not noticed")
	}
}

func TestQuarantineRefusedByPolicy(t *testing.T) {
	r := newQuarantineRig(t)
	r.fw.applyErr = fmt.Errorf("%w: Group Policy makes the firewall ignore local rules on the Domain profile", errFirewallPolicy)
	_, out := r.run(t, quarantineCmd())
	if out.OK || out.Quarantine.Active || !strings.Contains(out.Detail, "ignore local rules") {
		t.Errorf("reported %+v / %+v", out, out.Quarantine)
	}
	if st, _ := r.a.store.loadQuarantine(); st != nil {
		t.Errorf("a quarantine is recorded: %+v", st)
	}
}

// A policy that arrives while the quarantine is in force is reported once,
// not every minute, and so is its end.
func TestQuarantineOverriddenLater(t *testing.T) {
	r := newQuarantineRig(t)
	r.fw.note = "Whether Group Policy lets the rules take effect could not be fully checked (x)"
	if _, out := r.run(t, quarantineCmd()); !out.OK || !strings.Contains(out.Detail, "could not be fully checked") {
		t.Fatalf("reported %+v", out)
	}
	r.fw.missing, r.fw.applyErr = true, fmt.Errorf("%w: ignored", errFirewallPolicy)
	for range 3 {
		r.a.refreshQuarantine(context.Background())
	}
	if len(r.reports) != 2 {
		t.Fatalf("%d reports, want one more: %+v", len(r.reports), r.reports)
	}
	if out := r.reports[1]; out.OK || out.Quarantine.Active || !strings.Contains(out.Detail, "no longer in force") {
		t.Errorf("reported %+v", out)
	}
	r.fw.missing, r.fw.applyErr = false, nil
	for range 2 {
		r.a.refreshQuarantine(context.Background())
	}
	if out := r.reports[len(r.reports)-1]; len(r.reports) != 3 || !out.OK || !out.Quarantine.Active {
		t.Errorf("%d reports, last %+v", len(r.reports), out)
	}
}
