package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestPickBenchmark(t *testing.T) {
	policies := []store.CompliancePolicy{
		{ID: "d12", Name: "CIS Debian 12"}, {ID: "d13", Name: "CIS Debian 13"}, {ID: "u2404", Name: "CIS Ubuntu 24.04"},
		{ID: "ws25", Name: "CIS Windows Server 2025"}, {ID: "ws22", Name: "CIS Windows Server 2022"}, {ID: "w11", Name: "CIS Windows 11"},
		{ID: "r9", Name: "CIS Red Hat Enterprise Linux 9 Benchmark v2.0.0"}, {ID: "c7", Name: "CIS CentOS Linux 7 Benchmark v3.1.2."},
		{ID: "o9", Name: "cis_oracle_linux_9"}, {ID: "s15", Name: "CIS SUSE Linux Enterprise 15 Benchmark v1.1.0"},
		{ID: "a2", Name: "cis_amazon_linux_2"}, {ID: "a2023", Name: "CIS Benchmark for Amazon Linux 2023 Benchmark v1.0.0."},
		{ID: "m26", Name: "CIS macOS 26"}, {ID: "base", Name: "Linux baseline (built in)"},
	}
	cases := []struct {
		a     store.AgentRecord
		want  string
		exact bool
	}{
		{store.AgentRecord{OS: "linux", Platform: "debian", PlatformVersion: "12.15"}, "d12", true},
		{store.AgentRecord{OS: "linux", Platform: "raspbian", PlatformVersion: "13.7"}, "d13", true},
		{store.AgentRecord{OS: "linux", Platform: "ubuntu", PlatformVersion: "25.10"}, "u2404", false},
		{store.AgentRecord{OS: "windows", Platform: "Microsoft Windows Server 2025 Standard"}, "ws25", true},
		{store.AgentRecord{OS: "windows", Platform: "Microsoft Windows Server 2019 Datacenter"}, "ws22", false},
		{store.AgentRecord{OS: "windows", Platform: "Microsoft Windows 11 Pro"}, "w11", true},
		{store.AgentRecord{OS: "darwin", Platform: "darwin", PlatformVersion: "27.0.1"}, "m26", false},
		// As the agent names them.
		{store.AgentRecord{OS: "linux", Platform: "redhat", PlatformVersion: "9.6"}, "r9", true},
		{store.AgentRecord{OS: "linux", Platform: "centos", PlatformVersion: "7.9.2009"}, "c7", true},
		{store.AgentRecord{OS: "linux", Platform: "oracle", PlatformVersion: "9.4"}, "o9", true},
		{store.AgentRecord{OS: "linux", Platform: "sles", PlatformVersion: "15.5"}, "s15", true},
		{store.AgentRecord{OS: "linux", Platform: "amazon", PlatformVersion: "2"}, "a2", true},
		{store.AgentRecord{OS: "linux", Platform: "amazon", PlatformVersion: "2023.6.20241010"}, "a2023", true},
		{store.AgentRecord{OS: "linux", Platform: "opensuse-leap", PlatformVersion: "15.5"}, "", false},
		{store.AgentRecord{OS: "linux", Platform: "haos", PlatformVersion: "18.3"}, "", false},
	}
	for _, c := range cases {
		p, exact, ok := pickBenchmark(c.a, policies)
		if c.want == "" {
			if ok {
				t.Errorf("%s: no benchmark expected, got %s", c.a.Platform, p.ID)
			}
			continue
		}
		if !ok || p.ID != c.want || exact != c.exact {
			t.Errorf("%s %s: got %s exact=%v ok=%v", c.a.Platform, c.a.PlatformVersion, p.ID, exact, ok)
		}
	}
}

// CentOS has its own benchmark up to 8; without one, Red Hat's fits.
func TestCentOSFallsBackToRedHat(t *testing.T) {
	policies := []store.CompliancePolicy{{ID: "r9", Name: "cis_rhel9_linux"}, {ID: "d12", Name: "CIS Debian 12"}}
	p, exact, ok := pickBenchmark(store.AgentRecord{OS: "linux", Platform: "centos", PlatformVersion: "9"}, policies)
	if !ok || !exact || p.ID != "r9" {
		t.Errorf("got %q exact=%v ok=%v", p.ID, exact, ok)
	}
	if p, _, ok := pickBenchmark(store.AgentRecord{OS: "linux", Platform: "centos", PlatformVersion: "9"}, policies[1:]); ok {
		t.Errorf("CentOS got %q", p.ID)
	}
}

// CIS puts "Linux" or "OS" between the name and the version of most systems.
func TestBenchmarkFromTheOfficialTitle(t *testing.T) {
	for name, want := range map[string]struct {
		family  string
		version float64
	}{
		"CIS Debian Linux 12 Benchmark v1.1.0":                  {"debian", 12},
		"CIS Debian 12":                                         {"debian", 12},
		"CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0":           {"ubuntu", 24.04},
		"CIS Red Hat Enterprise Linux 9 Benchmark v2.0.0":       {"rhel", 9},
		"CIS Rocky Linux 9 Benchmark v2.0.0":                    {"rocky", 9},
		"CIS AlmaLinux OS 9 Benchmark v2.0.0":                   {"alma", 9},
		"CIS Fedora 28 Family Linux Benchmark v2.0.0":           {"fedora", 28},
		"CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0":  {"windows", 11},
		"CIS Microsoft Windows Server 2022 Benchmark v3.0.0":    {"windows server", 2022},
		"CIS Apple macOS 14.0 Sonoma Benchmark v1.1.0":          {"macos", 14},
		"CIS CentOS Linux 7 Benchmark v3.1.2.":                  {"centos", 7},
		"CIS SUSE Linux Enterprise 15 Benchmark v1.1.0":         {"suse", 15},
		"CIS Oracle Linux 9 Benchmark v1.0.0":                   {"oracle", 9},
		"CIS Benchmark for Amazon Linux 2023 Benchmark v1.0.0.": {"amazon", 2023},
		// The names of the files, as the import takes them.
		"cis_debian12":            {"debian", 12},
		"cis_ubuntu22-04":         {"ubuntu", 22.04},
		"cis_rhel9_linux":         {"rhel", 9},
		"cis_centos8_linux":       {"centos", 8},
		"cis_sles15_linux":        {"suse", 15},
		"cis_rocky_linux_9":       {"rocky", 9},
		"cis_alma_linux_9":        {"alma", 9},
		"cis_amazon_linux_2023":   {"amazon", 2023},
		"cis_win11_enterprise":    {"windows", 11},
		"cis_win2022":             {"windows server", 2022},
		"cis_apple_macOS_14.x":    {"macos", 14},
		"cis_oracle_database_19c": {},
		"cis_sqlserver_2019":      {},
		"cis_apache_24":           {},
		"CIS Oracle Database 19c": {},
		"CIS Distribution Independent Linux Benchmark v2.0.0":      {},
		"Linux baseline (built in)":                                {},
		"Ubuntu Linux hardening, reviewed 2026 by the server team": {},
	} {
		family, version, ok := policyBenchmark(name)
		if family != want.family || version != want.version || ok != (want.family != "") {
			t.Errorf("%s: %q %v %v", name, family, version, ok)
		}
	}
}

func TestHardeningScore(t *testing.T) {
	score, pass, fail, unknown := hardeningScore([]store.ComplianceResult{
		{State: "pass", Severity: "high"}, {State: "fail", Severity: "low"}, {State: "unknown", Severity: "critical"}, {State: "pass"},
	})
	// passed weight 3+1 of evaluated 3+1+1; unknown is left out
	if score != 80 || pass != 2 || fail != 1 || unknown != 1 {
		t.Fatalf("score %v pass %d fail %d unknown %d", score, pass, fail, unknown)
	}
	if s, _, _, _ := hardeningScore(nil); s != 0 {
		t.Fatal("no evaluated checks scores 0 (and is not shown)")
	}
	if csvSafe("=HYPERLINK(1)") != "'=HYPERLINK(1)" || csvSafe("ok") != "ok" {
		t.Fatal("CSV cells from endpoints must not become formulas")
	}
}

// An endpoint never scanned has no policy, benchmark or score, and no
// checked_at either, rather than year 1 (#102).
func TestUnscannedEndpointScoreLeavesOutCheckedAt(t *testing.T) {
	b, err := json.Marshal(endpointScore{AgentID: "agt-1", Hostname: "FIN-LT-0142", OS: "windows", Trend: []float64{}})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"checked_at", "policy_id", "benchmark", "score"} {
		if v, ok := got[k]; ok {
			t.Errorf("%s sent as %v for an endpoint never scanned", k, v)
		}
	}
	b, _ = json.Marshal(endpointScore{CheckedAt: time.Date(2026, 10, 20, 2, 14, 37, 0, time.UTC)})
	if !strings.Contains(string(b), `"checked_at":"2026-10-20T02:14:37Z"`) {
		t.Errorf("a scanned endpoint's checked_at is missing: %s", b)
	}
}
