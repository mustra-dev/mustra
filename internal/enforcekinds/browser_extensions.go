package enforcekinds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Browser extensions: Chromium's ExtensionInstallForcelist policy, which
// installs an extension for every user and keeps them from removing it.
// Windows holds it as numbered registry values and Linux as a file, so
// there is a kind for each over one form. On macOS the browsers take it
// only from a profile, which an MDM installs, so there is no kind for it.
//
// Both leave alone what somebody else put there. On Windows each entry is a
// value of its own. On Linux browsers do not join lists from two files, so
// where another file sets the list the answer is unknown and nothing is
// written: replacing it would remove extensions.

const (
	KindExtensionsWindows Kind = "browser_extensions_windows"
	KindExtensionsLinux   Kind = "browser_extensions_linux"
	// webStoreUpdateURL is where the Chrome Web Store serves updates. An
	// entry may leave it out.
	webStoreUpdateURL = "https://clients2.google.com/service/update2/crx"
	maxExtensions     = 50
	extensionsFile    = "mustra-extensions.json"
)

// BrowserExtension is one extension to install.
type BrowserExtension struct {
	// Name labels the setting; it never reaches a command.
	Name string `json:"name"`
	// ID is the extension's 32-letter ID.
	ID string `json:"id"`
	// UpdateURL is where the browser fetches it; blank is the Chrome Web
	// Store.
	UpdateURL string `json:"update_url,omitempty"`
}

// BrowserExtensionsConfig is the form of a browser extensions policy.
type BrowserExtensionsConfig struct {
	// Browsers are chrome, edge and, on Linux, chromium.
	Browsers   []string           `json:"browsers"`
	Extensions []BrowserExtension `json:"extensions"`
}

func DefaultBrowserExtensions() BrowserExtensionsConfig {
	return BrowserExtensionsConfig{Browsers: []string{"chrome", "edge"}, Extensions: []BrowserExtension{}}
}

var (
	extensionID = regexp.MustCompile(`^[a-p]{32}$`)
	// The characters are limited because the address is written into a
	// command: none of these means anything inside single quotes.
	extensionURL = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/%?=&+-]*)?$`)

	browserLabels = map[string]string{"chrome": "Chrome", "edge": "Edge", "chromium": "Chromium"}
	browserKeys   = map[string]string{"chrome": `Google\Chrome`, "edge": `Microsoft\Edge`}
	browserDirs   = map[string]string{"chrome": "/etc/opt/chrome", "edge": "/etc/opt/edge", "chromium": "/etc/chromium"}
)

func compileExtensions(kind Kind, c BrowserExtensionsConfig) ([]proto.EnforceSetting, error) {
	if len(c.Browsers) == 0 {
		return nil, fmt.Errorf("choose at least one browser")
	}
	if len(c.Extensions) == 0 {
		return nil, fmt.Errorf("add at least one extension")
	}
	if len(c.Extensions) > maxExtensions {
		return nil, fmt.Errorf("a policy holds at most %d extensions", maxExtensions)
	}
	seen := map[string]bool{}
	exts := make([]BrowserExtension, 0, len(c.Extensions))
	for i, e := range c.Extensions {
		e.ID, e.UpdateURL, e.Name = strings.TrimSpace(e.ID), strings.TrimSpace(e.UpdateURL), strings.TrimSpace(e.Name)
		if e.UpdateURL == "" {
			e.UpdateURL = webStoreUpdateURL
		}
		if e.Name == "" {
			e.Name = e.ID
		}
		switch {
		case !extensionID.MatchString(e.ID):
			return nil, fmt.Errorf("extension %d: an extension ID is 32 letters from a to p", i+1)
		case seen[e.ID]:
			return nil, fmt.Errorf("the extension %s is listed twice", e.ID)
		case len(e.UpdateURL) > 500 || !extensionURL.MatchString(e.UpdateURL):
			return nil, fmt.Errorf("extension %s: the update address has to be a plain https:// address", e.Name)
		case len(e.Name) > 100:
			return nil, fmt.Errorf("extension %d: a name is at most 100 characters", i+1)
		}
		seen[e.ID] = true
		exts = append(exts, e)
	}
	var out []proto.EnforceSetting
	done := map[string]bool{}
	for _, b := range c.Browsers {
		b = strings.ToLower(strings.TrimSpace(b))
		if done[b] {
			continue
		}
		done[b] = true
		label, ok := browserLabels[b]
		if ok && kind == KindExtensionsWindows {
			_, ok = browserKeys[b]
		}
		if !ok {
			return nil, fmt.Errorf("unknown browser %q", b)
		}
		if kind == KindExtensionsLinux {
			s, err := linuxExtensions(b, label, exts)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
			continue
		}
		for _, e := range exts {
			out = append(out, windowsExtension(b, label, e))
		}
	}
	return out, nil
}

func windowsExtension(browser, label string, e BrowserExtension) proto.EnforceSetting {
	key := psq(`HKLM:\SOFTWARE\Policies\` + browserKeys[browser] + `\ExtensionInstallForcelist`)
	entry := e.ID + ";" + e.UpdateURL
	wanted := psq(entry)
	if e.UpdateURL == webStoreUpdateURL {
		wanted += ", " + psq(e.ID)
	}
	return proto.EnforceSetting{
		ID: stableID(KindExtensionsWindows, browser, e.ID), Severity: "medium",
		Name: label + " installs " + e.Name,
		Rules: []string{"c:$k = Get-Item -LiteralPath " + key + " -ErrorAction SilentlyContinue; $found = 'missing'; " +
			"if ($k) { foreach ($n in $k.GetValueNames()) { $v = [string]$k.GetValue($n); " +
			"if (@(" + wanted + ") -ccontains $v) { $found = 'set'; break }; if ($v -like '" + e.ID + "*') { $found = 'from another address' } } }; $found -> r:^set$"},
		// New-Item -Force empties a key that exists, so only a missing one
		// is created. Numbering starts high, away from entries a person or
		// another tool is likely to number from 1.
		RemediateWindows: "$key = " + key + "; if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }; $k = Get-Item -LiteralPath $key; " +
			"$name = $k.GetValueNames() | Where-Object { [string]$k.GetValue($_) -like '" + e.ID + "*' } | Select-Object -First 1; " +
			"if (-not $name) { $i = 100; while ($k.GetValueNames() -contains [string]$i) { $i++ }; $name = [string]$i }; " +
			"New-ItemProperty -LiteralPath $key -Name $name -PropertyType String -Value " + psq(entry) + " -Force | Out-Null",
	}
}

func linuxExtensions(browser, label string, exts []BrowserExtension) (proto.EnforceSetting, error) {
	entries, names := []string{}, []string{}
	held := ""
	for _, e := range exts {
		entry := e.ID + ";" + e.UpdateURL
		entries, names = append(entries, entry), append(names, e.Name)
		held += ` && grep -qF '` + entry + `' "$o"`
	}
	slices.Sort(entries)
	var doc bytes.Buffer
	enc := json.NewEncoder(&doc)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string][]string{"ExtensionInstallForcelist": entries}); err != nil {
		return proto.EnforceSetting{}, err
	}
	body := "'" + strings.TrimSpace(doc.String()) + "'"
	vars := "d=" + browserDirs[browser] + "/policies/managed; f=$d/" + extensionsFile + "; "
	return proto.EnforceSetting{
		ID: stableID(KindExtensionsLinux, browser), Severity: "medium",
		Name: safeName(label + " installs " + strings.Join(names, ", ")),
		Rules: []string{"u:" + vars + `o=; for x in "$d"/*.json; do if [ "$x" != "$f" ] && grep -qs ExtensionInstallForcelist "$x"; then o=$x; break; fi; done; ` +
			`if [ -n "$o" ]; then if true` + held + `; then echo set; else echo "unknown: $o already sets the list, and browsers read only one; add the extensions there"; fi; ` +
			`elif [ "$(cat "$f" 2>/dev/null)" = ` + body + ` ]; then echo set; else echo missing; fi -> r:^set$`},
		// Written aside and moved, so a browser never reads half a file.
		RemediateLinux: "set -e; umask 022; " + vars + `mkdir -p "$d"; t=$(mktemp "$d/.mustra-XXXXXX"); printf '%s\n' ` + body + ` > "$t"; chmod 644 "$t"; mv -f "$t" "$f"`,
	}, nil
}

func safeName(s string) string {
	if r := []rune(s); len(r) > 200 {
		return string(r[:199]) + "…"
	}
	return s
}
