package enforcekinds

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	extA = "abcdefghijklmnopabcdefghijklmnop"
	extB = "ponmlkjihgfedcbaponmlkjihgfedcba"
)

func TestExtensionsRefusals(t *testing.T) {
	ok := BrowserExtension{Name: "A", ID: extA, UpdateURL: "https://console.example.com/saas-extension/update.xml"}
	for name, c := range map[string]BrowserExtensionsConfig{
		"no browser":          {Extensions: []BrowserExtension{ok}},
		"no extension":        {Browsers: []string{"chrome"}},
		"unknown browser":     {Browsers: []string{"netscape"}, Extensions: []BrowserExtension{ok}},
		"bad id":              {Browsers: []string{"chrome"}, Extensions: []BrowserExtension{{ID: "xyz"}}},
		"twice":               {Browsers: []string{"chrome"}, Extensions: []BrowserExtension{ok, ok}},
		"plain http":          {Browsers: []string{"chrome"}, Extensions: []BrowserExtension{{ID: extA, UpdateURL: "http://example.com/u.xml"}}},
		"quote in address":    {Browsers: []string{"chrome"}, Extensions: []BrowserExtension{{ID: extA, UpdateURL: "https://example.com/'; id; '"}}},
		"variable in address": {Browsers: []string{"chrome"}, Extensions: []BrowserExtension{{ID: extA, UpdateURL: "https://example.com/$(id)"}}},
	} {
		if _, err := Compile(KindExtensionsLinux, mustJSON(t, c)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	c := BrowserExtensionsConfig{Browsers: []string{"chromium"}, Extensions: []BrowserExtension{ok}}
	if _, err := Compile(KindExtensionsWindows, mustJSON(t, c)); err == nil {
		t.Error("Chromium has no policy key on Windows and was accepted")
	}
}

// The Linux check and fix are run as the endpoint would run them, in a
// folder of their own.
func TestLinuxExtensionsCheckAndFix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	root := t.TempDir()
	c := BrowserExtensionsConfig{Browsers: []string{"chrome"}, Extensions: []BrowserExtension{
		{Name: "SaaS", ID: extB, UpdateURL: "https://console.example.com/u.xml?a=1&b=2"}, {Name: "Store", ID: extA}}}
	settings, err := Compile(KindExtensionsLinux, mustJSON(t, c))
	if err != nil || len(settings) != 1 {
		t.Fatalf("%v %v", settings, err)
	}
	local := strings.NewReplacer("/etc/opt/chrome", root)
	command, matcher, _ := strings.Cut(strings.TrimPrefix(settings[0].Rules[0], "u:"), " -> ")
	if matcher != "r:^set$" {
		t.Fatalf("matcher %q", matcher)
	}
	run := func(cmd string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", local.Replace(cmd)).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	dir := filepath.Join(root, "policies", "managed")
	if got := run(command); got != "missing" {
		t.Fatalf("before: %q", got)
	}
	run(settings[0].RemediateLinux)
	if got := run(command); got != "set" {
		t.Fatalf("after the fix: %q", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, extensionsFile))
	want := `{"ExtensionInstallForcelist":["` + extA + `;https://clients2.google.com/service/update2/crx","` + extB + `;https://console.example.com/u.xml?a=1&b=2"]}` + "\n"
	if err != nil || string(raw) != want {
		t.Fatalf("file %q, want %q (%v)", raw, want, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".mustra-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	other := filepath.Join(dir, "company.json")
	if err := os.WriteFile(other, []byte(`{"ExtensionInstallForcelist":["`+extA+`"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := run(command); !strings.HasPrefix(got, "unknown:") || !strings.Contains(got, "company.json") {
		t.Errorf("another file sets the list: %q", got)
	}
	if err := os.WriteFile(other, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := run(command); got != "set" {
		t.Errorf("another file already holds every extension: %q", got)
	}
}
