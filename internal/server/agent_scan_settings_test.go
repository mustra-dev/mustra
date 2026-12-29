package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func agentReporting(t *testing.T, st proto.AgentSettings) store.AgentRecord {
	t.Helper()
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return store.AgentRecord{AgentID: "agt-1", Settings: raw}
}

// Drift drives a push every minute, so it may only name what a push can
// change; what it cannot is shown to the operator and nothing more.
func TestScanSettingsDrift(t *testing.T) {
	profile := &store.ClientProfile{Settings: proto.AgentSettings{ContainerUpdateChecks: "off", SBOMIntervalSeconds: 86400,
		SBOMRoots: []string{"/srv", `C:\Apps`}, SBOMExclude: []string{"/srv/tmp"}}}
	for _, c := range []struct {
		name     string
		profile  *store.ClientProfile
		reported proto.AgentSettings
		push     int
		shown    int
	}{
		{"nothing applied yet", profile, proto.AgentSettings{ContainerUpdateChecks: "on"}, 4, 4},
		{"applied", profile, proto.AgentSettings{ContainerUpdateChecks: "off", SBOMIntervalSeconds: 86400,
			SBOMRoots: []string{"/srv", `C:\Apps`}, SBOMExclude: []string{"/srv/tmp"}}, 0, 0},
		{"the host decides", profile, proto.AgentSettings{ContainerUpdateChecks: "on", SBOMIntervalSeconds: -1, SBOMRoots: []string{"/opt"},
			SBOMExclude: []string{"/srv/tmp"}, HostSet: []string{proto.HostSetContainerChecks, proto.HostSetSBOMRoots, proto.HostSetSBOMInterval}}, 0, 0},
		{"older agent", profile, proto.AgentSettings{LogLevel: "info"}, 0, 1},
		{"older agent, nothing new asked", &store.ClientProfile{Settings: proto.AgentSettings{LogLevel: "info"}}, proto.AgentSettings{LogLevel: "info"}, 0, 0},
		{"unset profile", &store.ClientProfile{}, proto.AgentSettings{ContainerUpdateChecks: "off", SBOMIntervalSeconds: -1}, 0, 0},
	} {
		a := agentReporting(t, c.reported)
		if got := settingsDrift(a, c.profile); len(got) != c.push {
			t.Errorf("%s: would push for %q", c.name, got)
		}
		got := profileDifferences(a, c.profile)
		if len(got) != c.shown {
			t.Errorf("%s: shows %q", c.name, got)
		}
		if c.name == "older agent" && !strings.Contains(strings.Join(got, " "), "newer agent") {
			t.Errorf("older agent: %q does not say what to do", got)
		}
	}
}

func TestNormalizeFactsScanSettings(t *testing.T) {
	long := make([]string, 500)
	for i := range long {
		long[i] = "/x"
	}
	f := proto.Facts{Settings: &proto.AgentSettings{ContainerUpdateChecks: "<b>", SBOMIntervalSeconds: -7, SBOMRoots: long,
		SBOMExclude: []string{"/a\x00b", strings.Repeat("é", 4000)}, HostSet: []string{"<i>", "sbom_roots", "sbom_roots", "sbom_roots", "sbom_roots"}}}
	normalizeFacts(&f)
	st := f.Settings
	if st.ContainerUpdateChecks != "" || st.SBOMIntervalSeconds != 0 || len(st.SBOMRoots) != proto.MaxSBOMRoots ||
		st.SBOMExclude[0] != "/ab" || len(st.SBOMExclude[1]) > 1024 || len(st.HostSet) != 3 || slices.Contains(st.HostSet, "<i>") {
		t.Errorf("not bounded: %+v", st)
	}
	// A host may set an interval no profile could.
	f = proto.Facts{Settings: &proto.AgentSettings{ContainerUpdateChecks: "off", SBOMIntervalSeconds: 60, HostSet: []string{proto.HostSetSBOMInterval}}}
	normalizeFacts(&f)
	if f.Settings.ContainerUpdateChecks != "off" || f.Settings.SBOMIntervalSeconds != 60 || len(f.Settings.HostSet) != 1 {
		t.Errorf("valid report changed: %+v", f.Settings)
	}
}

func TestSaveClientProfileScanSettings(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	save := func(settings string) (int, string) {
		name := idgen.New("profile-")
		rec := serveGated(f.s, "POST /api/clients/profiles", "POST", "/api/clients/profiles",
			`{"name":"`+name+`","upgrade_ring":1,"group_ids":[],"enabled":false,"settings":`+settings+`}`, admin, nil)
		var out saveClientProfileResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out.ID != "" {
			t.Cleanup(func() { _ = f.st.DeleteClientProfile(context.Background(), out.ID) })
		}
		return rec.Code, out.ID
	}
	many, _ := json.Marshal(slices.Repeat([]string{"/srv"}, proto.MaxSBOMRoots+1))
	for _, bad := range []string{
		`{"container_update_checks":"yes"}`, `{"sbom_interval_seconds":60}`, `{"sbom_interval_seconds":-2}`,
		`{"sbom_roots":["srv"]}`, `{"sbom_roots":["/srv/../etc"]}`, `{"sbom_roots":["\\\\server\\share"]}`, `{"sbom_roots":["/srv/*"]}`,
		`{"sbom_roots":["default","/srv"]}`, `{"sbom_exclude":["/a\u0000b"]}`, `{"sbom_exclude":["/srv/["]}`, `{"sbom_roots":` + string(many) + `}`,
	} {
		if code, _ := save(bad); code != http.StatusBadRequest {
			t.Errorf("%.80s: %d", bad, code)
		}
	}
	code, id := save(`{"container_update_checks":"off","sbom_interval_seconds":-1,"sbom_roots":["/srv","D:\\Apps"],"sbom_exclude":["/srv/*/cache"],"host_set":["sbom_roots"],"recursive_globs":true,"yara_level":2}`)
	if code != 200 {
		t.Fatalf("valid settings refused: %d", code)
	}
	p, err := f.st.GetClientProfile(ctx, id)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	if s := p.Settings; s.ContainerUpdateChecks != "off" || s.SBOMIntervalSeconds != -1 || len(s.SBOMRoots) != 2 || len(s.SBOMExclude) != 1 ||
		s.HostSet != nil || s.RecursiveGlobs || s.YaraLevel != 0 {
		t.Errorf("stored %+v", s)
	}
}

func TestRecursiveEvidenceNeedsAnAgentThatKnowsIt(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	report := func(id string, st *proto.AgentSettings) {
		if err := f.st.RecordFacts(ctx, proto.Facts{AgentID: id, Hostname: id, OS: "linux", Settings: st}); err != nil {
			t.Fatal(err)
		}
	}
	report(f.oldID, &proto.AgentSettings{LogLevel: "info"})
	report(f.newID, &proto.AgentSettings{RecursiveGlobs: true})
	for _, c := range []struct {
		id, path string
		want     int
	}{
		{f.oldID, "/var/www/*/x.php", 0},
		{f.oldID, "/var/www/**/*.php", http.StatusConflict},
		{f.newID, "/var/www/**/*.php", 0},
		{f.newID, "/var/www/a**b", http.StatusBadRequest},
		{f.newID, "www/**/x", http.StatusBadRequest},
		{f.newID, "/var/**/../x", http.StatusBadRequest},
	} {
		err := f.s.checkEvidencePatterns(ctx, c.id, "linux", []string{c.path})
		var he httpError
		got := 0
		if errors.As(err, &he) {
			got = he.code
		}
		if got != c.want || (err == nil) != (c.want == 0) {
			t.Errorf("%s: %d %v, want %d", c.path, got, err, c.want)
		}
	}
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	rec := serveGated(f.s, "POST /api/agents/{id}/evidence", "POST", "/api/agents/"+f.oldID+"/evidence",
		`{"kind":"files","paths":["/var/www/**/*.php"],"reason":"test"}`, admin, map[string]string{"id": f.oldID})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "upgrade") {
		t.Errorf("route answered %d %s", rec.Code, rec.Body)
	}
}

// OSV refuses a whole batch that names an ecosystem it does not know, so
// Conda is kept in the inventory and never looked up.
func TestNewEcosystemsAreKeptAndCondaIsNotLookedUp(t *testing.T) {
	in, _ := json.Marshal(proto.SBOMReport{Components: []proto.SBOMComponent{
		{Ecosystem: "Packagist", Name: "monolog/monolog", Version: "3.5.0", PURL: "pkg:composer/monolog/monolog@3.5.0"},
		{Ecosystem: "crates.io", Name: "regex", Version: "1.10.2", PURL: "pkg:cargo/regex@1.10.2"},
		{Ecosystem: "Conda", Name: "openssl", Version: "3.2.0", PURL: "pkg:conda/openssl@3.2.0"}}})
	raw, err := normalizeSBOMReport(in)
	if err != nil {
		t.Fatal(err)
	}
	var out proto.SBOMReport
	_ = json.Unmarshal(raw, &out)
	if len(out.Components) != 3 {
		t.Fatalf("kept %+v", out.Components)
	}
	for _, c := range out.Components {
		if got, want := proto.SBOMOSVEcosystem(c.Ecosystem), c.Ecosystem != "Conda"; got != want {
			t.Errorf("%s looked up: %v", c.Ecosystem, got)
		}
	}
}
