package server

import (
	"os/exec"
	"strings"
	"testing"
)

// Windows Server 2016 has .NET Framework 4.6.2, whose programs offer TLS 1.0
// at most unless they say otherwise, and most servers refuse that.
func TestWindowsCommandsOfferTLS12(t *testing.T) {
	c := installCommands("https://console.example.com", "mte_x", "", false, "x", "x")
	_, enroll := enrollCommands("https://console.example.com", "mte_x", "")
	for name, cmd := range map[string]string{"install": c["windows"], "install, plain": c["windows_plain"],
		"update": legacyUpdateCommand("https://console.example.com", "windows", ""), "first sign-in": enroll, "install.ps1": renderInstallPs1(t)} {
		tls, get := strings.Index(cmd, psOfferTLS12), strings.Index(cmd, "irm ")
		if name == "install.ps1" {
			get = strings.Index(cmd, "Invoke-WebRequest")
		}
		if tls < 0 || get < tls {
			t.Errorf("%s: TLS 1.2 is not offered before the download: %.200s", name, cmd)
		}
	}
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not available")
	}
	for before, want := range map[string]string{
		"SystemDefault": "SystemDefault", // Windows chooses, TLS 1.3 included
		"Tls":           "Tls, Tls12",
		"Tls12":         "Tls12",
	} {
		out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol='`+before+`'; `+
			psOfferTLS12+`[string][Net.ServicePointManager]::SecurityProtocol`).CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || got != want {
			t.Errorf("%s became %q, want %q (%v)", before, got, want, err)
		}
	}
}

// The first sign-in script reports, and tries to enroll until it works.
func TestWindowsFirstLogonRetries(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not available")
	}
	cmd, err := answerData{StatusURL: "http://b/s", EnrollWindows: "enroll"}.WindowsFirstLogon()
	if err != nil {
		t.Fatal(err)
	}
	_, run, _ := strings.Cut(strings.TrimSuffix(cmd, `"`), `-Command "`)
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", `$global:n=0; function report { "$args" | Out-Host; throw "no answer" }; Set-Alias irm report -Force; function sleep { "sleep $args" }; `+
		`function enroll { $global:n++; if ($global:n -lt 3) { throw "not yet" }; "enrolled at $global:n" }; `+run).CombinedOutput()
	if got := strings.Join(strings.Fields(string(out)), " "); err != nil || got != "-UseBasicParsing -Method Post -Body status=installed -Uri http://b/s sleep 20 sleep 20 enrolled at 3" {
		t.Errorf("%v: %q", err, got)
	}
}

// An address so long that only the TLS part does not fit is still accepted.
func TestWindowsFirstLogonKeepsLongAddresses(t *testing.T) {
	_, enroll := enrollCommands("https://"+strings.Repeat("a", 170)+".example.com", strings.Repeat("t", 46), "")
	cmd, err := answerData{StatusURL: "http://b/s", EnrollWindows: enroll}.WindowsFirstLogon()
	if err != nil || len(cmd) > windowsFirstLogonMax {
		t.Errorf("%d characters, %v", len(cmd), err)
	}
}

// An install can fail at starting the agent, with the service and its files in
// place. It had nothing in Apps & features then, and no uninstall.ps1.
func TestInstallPs1LeavesAnUninstallerWhenItFails(t *testing.T) {
	script := renderInstallPs1(t)
	registered := strings.Index(script, "-Name UninstallString")
	written := strings.Index(script, "Set-Content -Path $UninstallScript")
	checked := strings.Index(script, "agent checksum mismatch")
	stopped := strings.Index(script, "$ExistingService = Get-Service mustra-agent")
	created := strings.Index(script, "New-Service -Name mustra-agent")
	if checked < 0 || written < checked || registered < written || stopped < registered || created < stopped {
		t.Errorf("want checksum < uninstaller < its entry < the service, got %d %d %d %d %d", checked, written, registered, stopped, created)
	}
	// An update that fails must not say that the endpoint has the new version.
	if v := strings.Index(script, "-Name DisplayVersion"); v < strings.Index(script, "did not stay running") {
		t.Error("the new version is entered before the new agent runs")
	}
	// Recreating the key would drop the version of the agent that is there.
	if strings.Contains(script, "New-Item -Path $Uninstall -Force | Out-Null\nSet") {
		t.Error("the entry is made anew at every update")
	}
}
