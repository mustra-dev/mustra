package agent

import (
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestAppLockerState(t *testing.T) {
	col := func(typ, mode string, rules int) proto.AppControlCollection {
		return proto.AppControlCollection{Type: typ, Mode: mode, Rules: rules}
	}
	for name, c := range map[string]struct {
		cols         []proto.AppControlCollection
		service      bool
		engine, mode string
	}{
		"no policy": {nil, true, "none", "off"},
		"nothing configured": {[]proto.AppControlCollection{
			col("Exe", "NotConfigured", 0), col("Msi", "NotConfigured", 0)}, true, "none", "off"},
		"programs enforced, the rest not configured": {[]proto.AppControlCollection{
			col("Appx", "NotConfigured", 0), col("Dll", "NotConfigured", 0), col("Exe", "Enabled", 3), col("Msi", "NotConfigured", 0), col("Script", "NotConfigured", 0)}, true, "applocker", "enforce"},
		"programs audited, the rest not configured": {[]proto.AppControlCollection{
			col("Exe", "AuditOnly", 3), col("Msi", "NotConfigured", 0)}, true, "applocker", "audit"},
		"not configured, but with rules": {[]proto.AppControlCollection{col("Exe", "NotConfigured", 3)}, true, "applocker", "enforce"},
		"both":                           {[]proto.AppControlCollection{col("Exe", "Enabled", 3), col("Script", "AuditOnly", 2)}, true, "applocker", "mixed"},
		"the service is stopped":         {[]proto.AppControlCollection{col("Exe", "Enabled", 3)}, false, "applocker", "off"},
	} {
		if engine, mode := appLockerState(c.cols, c.service); engine != c.engine || mode != c.mode {
			t.Errorf("%s: %s/%s, want %s/%s", name, engine, mode, c.engine, c.mode)
		}
	}
}

// Without a store the cmdlet answers with settings that Group Policy may have
// overridden.
func TestPostureReadsTheFirewallInEffect(t *testing.T) {
	if !strings.Contains(postureScript, "Get-NetFirewallProfile -PolicyStore ActiveStore |") {
		t.Error("the firewall is not read from the active store")
	}
	if !strings.Contains(postureScript, "Get-AppLockerPolicy -Effective -Xml") || strings.Contains(postureScript, "AppLockerPolicy -Local") {
		t.Error("AppLocker rules from Group Policy are left out")
	}
}
