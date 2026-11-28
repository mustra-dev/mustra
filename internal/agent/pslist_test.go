package agent

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestPSStringListPayload checks what psStringList sends; the Windows test
// (pslist_windows_test.go) runs it.
func TestPSStringListPayload(t *testing.T) {
	m := regexp.MustCompile(`FromBase64String\("([^"]+)"\)`)
	for _, items := range [][]string{nil, {"a"}, {`x "y" [z]`, "b"}} {
		ps := psStringList("sel", items)
		if !strings.HasPrefix(ps, "$sel = @()\n") || strings.Contains(ps, "@(ConvertFrom-Json") {
			t.Fatalf("%v: %s", items, ps)
		}
		g := m.FindStringSubmatch(ps)
		if g == nil {
			t.Fatalf("no payload: %s", ps)
		}
		raw, err := base64.StdEncoding.DecodeString(g[1])
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		if err := json.Unmarshal(raw, &got); err != nil || got == nil || len(got) != len(items) {
			t.Fatalf("%v: payload %s (%v)", items, raw, err)
		}
	}
}

// TestNoWrappedConvertFromJSON keeps the agent's PowerShell from wrapping
// ConvertFrom-Json in @(): in Windows PowerShell 5.1 that is an array
// holding the array, and it silently stopped every Windows patch job in
// 1.7.0. Use psStringList, or foreach over the result.
func TestNoWrappedConvertFromJSON(t *testing.T) {
	bad := regexp.MustCompile(`@\(\s*ConvertFrom-Json`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := bad.FindIndex(b); loc != nil {
			t.Errorf("%s:%d wraps ConvertFrom-Json in @(); use psStringList", f, 1+strings.Count(string(b[:loc[0]]), "\n"))
		}
	}
}
