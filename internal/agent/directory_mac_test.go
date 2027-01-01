package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Setup Assistant owns the display of a new Mac. The directory sensor listed
// its account as somebody who was signed in.
func TestMacDirectoryLeavesOutSetupAssistant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "stat"), []byte("#!/bin/sh\necho \"$CONSOLE_OWNER\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for owner, want := range map[string]bool{"_mbsetupuser": false, "root": false, "loginwindow": false, "ada.example": true} {
		t.Setenv("CONSOLE_OWNER", owner)
		found := false
		for _, u := range directoryDarwin(t.Context()).Users {
			found = found || u.Name == owner
		}
		if found != want && owner != "root" { // root may be signed in where the test runs
			t.Errorf("%s listed: %v, want %v", owner, found, want)
		}
	}
}

func TestPostureScriptPrintsUTF8(t *testing.T) {
	if !strings.HasPrefix(postureScript, psUTF8Output) {
		t.Error("the posture script prints in the console's code page")
	}
}
