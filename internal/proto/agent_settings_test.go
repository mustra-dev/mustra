package proto

import (
	"strings"
	"testing"
)

func TestCheckScanSettings(t *testing.T) {
	good := []AgentSettings{
		{},
		{ContainerUpdateChecks: "off", SBOMIntervalSeconds: -1},
		{ContainerUpdateChecks: "on", SBOMIntervalSeconds: 3600, SBOMRoots: []string{"/", `C:\Apps`, "D:/x", "/srv/app[1]"}},
		{SBOMRoots: []string{"default"}, SBOMExclude: []string{"default"}, SBOMIntervalSeconds: 2592000},
		{SBOMExclude: []string{"/home/*/.cache", `C:\Users\*\AppData`}},
	}
	for _, s := range good {
		if err := s.CheckScanSettings(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	bad := map[string]AgentSettings{
		"switch":         {ContainerUpdateChecks: "yes"},
		"too often":      {SBOMIntervalSeconds: 3599},
		"too rarely":     {SBOMIntervalSeconds: 2592001},
		"below off":      {SBOMIntervalSeconds: -2},
		"relative":       {SBOMRoots: []string{"srv"}},
		"empty":          {SBOMRoots: []string{""}},
		"network share":  {SBOMRoots: []string{`\\server\share`}},
		"drive only":     {SBOMRoots: []string{"C:"}},
		"dot dot":        {SBOMRoots: []string{"/srv/../etc"}},
		"windows dotdot": {SBOMExclude: []string{`C:\a\..\b`}},
		"root pattern":   {SBOMRoots: []string{"/home/*"}},
		"control":        {SBOMRoots: []string{"/a\x00b"}},
		"not UTF-8":      {SBOMRoots: []string{"/a\xff"}},
		"long":           {SBOMRoots: []string{"/" + strings.Repeat("a", 512)}},
		"many":           {SBOMRoots: strings.Split(strings.Repeat("/a ", 32)+"/a", " ")},
		"many excludes":  {SBOMExclude: strings.Split(strings.Repeat("/a ", 64)+"/a", " ")},
		"bad pattern":    {SBOMExclude: []string{"/a/[b"}},
		"default mixed":  {SBOMRoots: []string{"/srv", "default"}},
	}
	for name, s := range bad {
		if s.CheckScanSettings() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckEvidencePattern(t *testing.T) {
	for _, c := range []struct {
		pattern       string
		windows       bool
		recursive, ok bool
	}{
		{"/tmp/.x/*", false, false, true},
		{"relative/*", false, false, true}, // as before: only ** is held to more
		{"/var/www/**/*.php", false, true, true},
		{"/**", false, true, true},
		{`C:\Users\**\*.lnk`, true, true, true},
		{"C:/Users/**", true, true, true},
		{"www/**", false, true, false},
		{`\\server\share\**`, true, true, false},
		{`C:\Users\**`, false, true, false},
		{"/a**/b", false, true, false},
		{"/a/***", false, true, false},
		{"/a/../**", false, true, false},
		{"/a/**/[b", false, true, false},
	} {
		if got := RecursiveEvidencePattern(c.pattern, c.windows); got != c.recursive {
			t.Errorf("%s: recursive %v", c.pattern, got)
		}
		if err := CheckEvidencePattern(c.pattern, c.windows); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.pattern, err)
		}
	}
}

func TestSBOMOSVEcosystem(t *testing.T) {
	for e, want := range map[string]bool{"npm": true, "Packagist": true, "crates.io": true, "Conda": false, "": false, "cargo": false} {
		if SBOMOSVEcosystem(e) != want {
			t.Errorf("%s: %v", e, !want)
		}
	}
}
