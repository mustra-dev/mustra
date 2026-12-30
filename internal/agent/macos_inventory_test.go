package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// JSON has no dates and no binary data, so an Info.plist with either gave no
// version at all when it was read through JSON.
func TestAppVersionWithDatesAndDataInThePlist(t *testing.T) {
	const head = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
	<key>CFBundleExecutable</key><string>Example App</string>
	<key>CFBundleIdentifier</key><string>com.example.app</string>
`
	for name, c := range map[string]struct{ plist, version, executable string }{
		"plain":         {head + "<key>CFBundleShortVersionString</key><string>4.2.1</string></dict></plist>", "4.2.1", "example app"},
		"date and data": {head + "<key>BuildDate</key><date>2026-10-17T09:02:11Z</date><key>Token</key><data>AAEC</data><key>CFBundleShortVersionString</key><string> 4.2.1 </string></dict></plist>", "4.2.1", "example app"},
		"no version":    {head + "<key>CFBundleShortVersionString</key><integer>4</integer></dict></plist>", "", "example app"},
		"not a plist":   {"<html>", "", ""},
		"cut off":       {head, "", ""},
		"an array":      {`<plist version="1.0"><array/></plist>`, "", ""},
	} {
		bundle := filepath.Join(t.TempDir(), "Example.app")
		if err := os.MkdirAll(filepath.Join(bundle, "Contents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), []byte(c.plist), 0o644); err != nil {
			t.Fatal(err)
		}
		if v, e := appBundleInfo(bundle); v != c.version || e != c.executable {
			t.Errorf("%s: %q %q, want %q %q", name, v, e, c.version, c.executable)
		}
	}
	if v, e := appBundleInfo(filepath.Join(t.TempDir(), "none.app")); v != "" || e != "" {
		t.Errorf("no bundle: %q %q", v, e)
	}
}

// The format is that of printSearch in Apple's dscl.
func TestDsclSearchName(t *testing.T) {
	const guid = "\t\tGeneratedUID = (\n    \"6B3D7A4A-A795-4569-8640-2105F73EEA6B\"\n)\n"
	for in, want := range map[string]string{
		"":                              "",
		"testsubgroup" + guid:           "testsubgroup",
		`CORP\domain admins` + guid:     `CORP\domain admins`,
		"it" + guid + "it" + guid:       "it",
		"one" + guid + "two" + guid:     "",
		"<dscl_cmd> DS Error: -14136\n": "",
	} {
		if got := dsclSearchName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
