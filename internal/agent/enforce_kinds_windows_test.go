package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/mustra-dev/mustra/internal/enforcekinds"
	"github.com/mustra-dev/mustra/internal/proto"
)

func compileKind(t *testing.T, kind enforcekinds.Kind, config any) []proto.EnforceSetting {
	t.Helper()
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := enforcekinds.Compile(kind, raw)
	if err != nil {
		t.Fatal(err)
	}
	return settings
}

// Reads this machine's real account and audit policy and changes nothing.
// What it holds is the machine's business; that every check gets an answer
// is what is tested, since a mistyped key or GUID would read as unknown.
func TestWindowsAccountChecksAnswer(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("auditpol needs an elevated account")
	}
	c := enforcekinds.DefaultWindowsAccounts()
	// secedit answers administrators only. A service account such as CI's is
	// elevated without being one, and can still read the audit policy.
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	if member, err := windows.Token(0).IsMember(admins); err != nil || !member {
		t.Logf("not an administrator (%v): the account policy is not read", err)
		c = enforcekinds.WindowsAccountsConfig{}
	}
	c.Audit = map[string]string{}
	for _, a := range enforcekinds.AuditSubcategories {
		c.Audit[a.Key] = "both"
	}
	for _, s := range compileKind(t, enforcekinds.KindWindowsAccounts, c) {
		res := evaluateCheck(context.Background(), proto.ComplianceCheck{ID: s.ID, Title: s.Name, Rules: s.Rules})
		t.Logf("%s: %s", s.Name, res.State)
		if res.State == "unknown" {
			t.Errorf("%s: %s", s.Name, res.Detail)
		}
	}
}

// Runs the extension check and fix for real, under a key of its own.
func TestWindowsExtensionFix(t *testing.T) {
	root := fmt.Sprintf(`HKCU:\Software\mustra-test-%d`, os.Getpid())
	t.Cleanup(func() { runCheckCommand(context.Background(), "Remove-Item -Path '"+root+"' -Recurse -Force") })
	const id, keep = "abcdefghijklmnopabcdefghijklmnop", "ponmlkjihgfedcbaponmlkjihgfedcba"
	key := root + `\Google\Chrome\ExtensionInstallForcelist`
	runCheckCommand(context.Background(), "New-Item -Path '"+key+"' -Force | Out-Null; New-ItemProperty -LiteralPath '"+key+"' -Name 100 -Value '"+keep+"' | Out-Null")
	s := compileKind(t, enforcekinds.KindExtensionsWindows, enforcekinds.BrowserExtensionsConfig{Browsers: []string{"chrome"},
		Extensions: []enforcekinds.BrowserExtension{{Name: "Test", ID: id, UpdateURL: "https://console.example.com/u.xml"}}})[0]
	s.Rules[0] = strings.ReplaceAll(s.Rules[0], `HKLM:\SOFTWARE\Policies`, root)
	s.RemediateWindows = strings.ReplaceAll(s.RemediateWindows, `HKLM:\SOFTWARE\Policies`, root)
	s.Enforce = true
	if res := enforceSetting(context.Background(), s); res.State != "remediated" {
		t.Fatalf("%+v", res)
	}
	if res := enforceSetting(context.Background(), s); res.State != "compliant" {
		t.Fatalf("second pass: %+v", res)
	}
	out, _ := runCheckCommand(context.Background(), "$k = Get-Item -LiteralPath '"+key+"'; foreach ($n in $k.GetValueNames()) { $n + '=' + $k.GetValue($n) }")
	if !strings.Contains(out, "100="+keep) || !strings.Contains(out, "101="+id+";https://console.example.com/u.xml") {
		t.Errorf("values are %q", out)
	}
}
