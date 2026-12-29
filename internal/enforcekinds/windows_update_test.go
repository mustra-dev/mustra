package enforcekinds

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsUpdatePolicy(t *testing.T) {
	compile := func(c WindowsUpdateConfig) (string, int, error) {
		raw, _ := json.Marshal(c)
		list, err := Compile(KindWindowsUpdate, raw)
		all := ""
		for _, s := range list {
			all += s.Name + "\n" + s.Rules[0] + "\n" + s.RemediateWindows + "\n"
		}
		return all, len(list), err
	}
	for _, bad := range []WindowsUpdateConfig{
		{}, {FeatureUpdates: "hold"}, {FeatureUpdates: "hold", Version: "24H2'; evil"}, {FeatureUpdates: "hold", Version: "Windows 11"},
		{FeatureUpdates: "later"}, {Drivers: "maybe"},
	} {
		if _, _, err := compile(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	got, n, err := compile(WindowsUpdateConfig{FeatureUpdates: "hold", Version: " 24h2 ", Drivers: "exclude"})
	if err != nil || n != 2 || !strings.Contains(got, "$version = '24H2'") || !strings.Contains(got, "$version = '22H2'") {
		t.Fatalf("%d %v\n%s", n, err, got)
	}
	// Windows 10 has 21H2 itself.
	if got, _, err = compile(WindowsUpdateConfig{FeatureUpdates: "hold", Version: "21H2"}); err != nil || strings.Contains(got, "'22H2'") {
		t.Fatalf("%v\n%s", err, got)
	}
	if got, n, err = compile(WindowsUpdateConfig{FeatureUpdates: "any"}); err != nil || n != 1 || strings.Contains(got, "New-ItemProperty") {
		t.Fatalf("%d %v\n%s", n, err, got)
	}
}
