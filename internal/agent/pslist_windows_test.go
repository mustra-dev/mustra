//go:build windows

package agent

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// TestPSStringListInWindowsPowerShell runs psStringList's output in
// powershell.exe, which is Windows PowerShell 5.1: the one whose
// ConvertFrom-Json broke every Windows patch job in 1.7.0 and the one the
// agent runs. A list of one is the case that failed.
func TestPSStringListInWindowsPowerShell(t *testing.T) {
	defender := "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.463.514.0) - Current Channel (Broad)"
	cases := [][]string{
		nil,
		{defender},
		{defender, `2026-11 Cumulative Update for Windows 11 "24H2" [x64] $env:PATH 'quoted' — ü`},
	}
	for _, items := range cases {
		script := psStringList("sel", items) +
			"Write-Output (\"COUNT \" + $sel.Count)\n" +
			"foreach ($s in $sel) { Write-Output (\"ITEM \" + $s) }\n"
		for _, it := range items {
			script += "if (-not ($sel -contains " + psQuote(it) + ")) { Write-Output 'MISSING' }\n"
		}
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", items, err, out)
		}
		var got []string
		count := ""
		for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
			switch {
			case strings.HasPrefix(line, "COUNT "):
				count = strings.TrimPrefix(line, "COUNT ")
			case strings.HasPrefix(line, "ITEM "):
				got = append(got, strings.TrimPrefix(line, "ITEM "))
			case line == "MISSING":
				t.Errorf("%v: -contains did not find a selected title\n%s", items, out)
			}
		}
		if want := len(items); count != strconv.Itoa(want) || len(got) != want {
			t.Errorf("%v: count %q, items %q\n%s", items, count, got, out)
		}
	}
}
