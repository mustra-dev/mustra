package agent

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// useCP850 reads the code page of a German Windows, as far as needed here.
func useCP850(t *testing.T) {
	old := decodeOEM
	t.Cleanup(func() { decodeOEM = old })
	decodeOEM = func(b []byte) string {
		var s strings.Builder
		for _, c := range b {
			switch c {
			case 0x81:
				s.WriteRune('ü')
			case 0x84:
				s.WriteRune('ä')
			default:
				s.WriteByte(c)
			}
		}
		return s.String()
	}
}

func TestConsoleText(t *testing.T) {
	useCP850(t)
	for in, want := range map[string]string{
		"plain\r\n":                                 "plain\r\n",
		"schon UTF-8 ü":                             "schon UTF-8 ü",
		"Zugriff f\x81r Benutzer verweigert\r\n":    "Zugriff für Benutzer verweigert\r\n",
		"Gerät (UTF-8)\nGer\x84t (850)\nletzte ü\n": "Gerät (UTF-8)\nGerät (850)\nletzte ü\n",
	} {
		if got := consoleText([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	var lines []string
	w := &actionOutput{emit: func(l string) { lines = append(lines, l) }}
	w.Write([]byte("Ger\x84t\r\nGerät\r\n"))
	if len(lines) != 2 || lines[0] != "Gerät" || lines[1] != "Gerät" {
		t.Errorf("package output: %q", lines)
	}
}

func TestDropPartialRune(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "abc": "abc", "für": "für", "f\xc3": "f", "a\xe2\x82": "a", "a€": "a€", "\xf0\x9f\x98": "",
	} {
		if got := string(dropPartialRune([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestPowerShellIsAskedForUTF8(t *testing.T) {
	set := strings.TrimSpace(psUTF8Output)
	for name, c := range map[string]struct {
		source string
		sep    string // "" when the source must stay as it is
	}{
		"a command":           {"Get-Service", "; "},
		"a comment first":     {"# install\r\nGet-Service", "; "},
		"a type":              {"[Net.ServicePointManager]::SecurityProtocol = 'Tls12'", "; "},
		"a typed variable":    {"[int]$n = 5", "; "},
		"requires":            {"#Requires -Version 5\nGet-Service", "\n"},
		"param":               {"param($a)\nGet-Service", ""},
		"param after help":    {"<#\n.SYNOPSIS\n x #>\n# note\n\n  Param (\n$a)", ""},
		"attributes":          {"[CmdletBinding()]\nparam([string]$a)", ""},
		"using":               {"using namespace System.IO\n[File]::Exists('x')", ""},
		"a named block":       {"begin { } process { }", ""},
		"param and requires":  {"#requires -RunAsAdministrator\nparam($a)", ""},
		"a name like a block": {"$param = 1", "; "},
	} {
		want := c.source
		if c.sep != "" {
			want = set + c.sep + c.source
		}
		if got := psWithUTF8(c.source); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestDeployScriptSource(t *testing.T) {
	ps := deployScriptSource("powershell", "Write-Output 'ü'")
	if !strings.HasPrefix(ps, "\xef\xbb\xbf"+strings.TrimSpace(psUTF8Output)+"; Write-Output 'ü'\n") || !strings.HasSuffix(ps, "exit $LASTEXITCODE }\n") {
		t.Errorf("powershell: %q", ps)
	}
	if got, want := deployScriptSource("batch", "echo ü\ngoto ende\r\n:ende\n"), "@chcp 65001 >nul\r\necho ü\r\ngoto ende\r\n:ende\r\n"; got != want {
		t.Errorf("batch: %q, want %q", got, want)
	}
	for _, lang := range []string{"shell", "python"} {
		if got := deployScriptSource(lang, "a\nb"); got != "a\nb" {
			t.Errorf("%s: %q", lang, got)
		}
	}
}

func FuzzConsoleText(f *testing.F) {
	f.Add([]byte("Ger\x84t\r\nGerät"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if utf8.Valid(b) && consoleText(b) != string(b) {
			t.Fatal("changed text that was UTF-8")
		}
		if cut := dropPartialRune(b); len(b)-len(cut) >= utf8.UTFMax {
			t.Fatalf("dropped %d bytes", len(b)-len(cut))
		}
		decodeUTF16(b)
	})
}
