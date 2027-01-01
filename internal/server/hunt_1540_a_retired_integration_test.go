package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// retire takes an endpoint out of management by hand.
func (f *softwareRolloutFixture) retire(id string) {
	f.t.Helper()
	if err := f.st.SetAgentManaged(f.t.Context(), id, false, "sold"); err != nil {
		f.t.Fatal(err)
	}
}

func (f *softwareRolloutFixture) vulnerable(id string, vulns ...string) {
	f.t.Helper()
	var rows []store.AgentVulnerability
	for _, v := range vulns {
		rows = append(rows, store.AgentVulnerability{AgentID: id, PackageName: "openssl", PackageVersion: "1", VulnID: v, Severity: "critical", CheckedAt: time.Now()})
	}
	if err := f.st.ReplaceAgentVulnerabilities(f.t.Context(), id, rows); err != nil {
		f.t.Fatal(err)
	}
}

func (f *softwareRolloutFixture) ask(s *Server, path string, out any) string {
	f.t.Helper()
	route, _, _ := strings.Cut(path, "?")
	rec := serveGated(s, "GET "+route, "GET", path, "", f.author, nil)
	if rec.Code != 200 {
		f.t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			f.t.Fatal(err)
		}
	}
	return rec.Body.String()
}

// What an endpoint that was retired last reported is kept for its own page,
// and is no news and no part of the fleet's numbers.
func TestRetiredEndpointsAreNoRisk(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := t.Context()
	retired, kept := f.ids[0], f.ids[1]
	if err := f.st.SetSetting(ctx, settingVulnAlertsBaselined, "done", "test"); err != nil {
		t.Fatal(err)
	}
	announced := func() string {
		t.Helper()
		if err := s.announceNewVulnerabilities(ctx); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for {
			select {
			case ev := <-s.integrations().queue:
				b.WriteString(ev.Body)
			default:
				return b.String()
			}
		}
	}
	f.vulnerable(retired)
	f.vulnerable(kept)
	announced()
	f.vulnerable(retired, "OLD-"+retired)
	announced()

	f.retire(retired)
	f.vulnerable(retired, "OLD-"+retired, "NEW-"+retired)
	f.vulnerable(kept, "NEW-"+kept)
	if got := announced(); strings.Contains(got, retired) || !strings.Contains(got, "NEW-"+kept) {
		t.Errorf("announced: %s", got)
	}
	for _, path := range []string{"/api/risk", "/api/risk?view=grouped", "/api/risk?vuln_id=NEW-" + retired, "/api/risk/levels", "/api/risk/scores", "/api/risk/exploitability", "/api/risk/remediation", "/api/health"} {
		if strings.Contains(f.ask(s, path, nil), retired) {
			t.Errorf("%s has the retired endpoint", path)
		}
	}
	if got := f.ask(s, "/api/risk/scores", nil); !strings.Contains(got, kept) {
		t.Error("an endpoint of the fleet has no score")
	}
	if got := f.ask(s, "/api/risk?agent_id="+retired, nil); !strings.Contains(got, "NEW-"+retired) {
		t.Error("its own page lost its findings")
	} else if !strings.Contains(got, "have not been looked up yet") {
		t.Error("its own page does not say that its packages were not looked up")
	}

	// What was announced for it stays announced, however long it is away.
	if err := f.st.PruneVulnAlerts(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Back in service, what nobody was told about is news after all.
	if err := f.st.SetAgentManaged(ctx, retired, true, ""); err != nil {
		t.Fatal(err)
	}
	s = f.server()
	if got := announced(); !strings.Contains(got, "NEW-"+retired) || strings.Contains(got, "OLD-"+retired) {
		t.Errorf("after it came back: %s", got)
	}
}
