package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// "No such file" is an answer only when every file was looked at: a rule that
// says a file must not exist passed on a tree too large to search.
func TestDirectoryRuleCutShortIsUnknown(t *testing.T) {
	deep := t.TempDir()
	at := filepath.Join(deep, "a", "b", "c")
	if err := os.MkdirAll(at, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(at, "bad.conf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, known := evaluateDirRule(deep, `r:bad\.conf`, true); ok || known {
		t.Errorf("below the depth limit: ok=%v known=%v, want unknown", ok, known)
	}

	many := t.TempDir()
	for i := range dirRuleMaxFiles {
		if err := os.WriteFile(filepath.Join(many, fmt.Sprintf("a%04d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Exactly the limit was searched completely.
	if ok, known := evaluateDirRule(many, `r:^z`, true); ok || !known {
		t.Errorf("at the file limit: ok=%v known=%v, want a definite no", ok, known)
	}
	if err := os.WriteFile(filepath.Join(many, "zz"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, known := evaluateDirRule(many, `r:^z`, true); ok || known {
		t.Errorf("over the file limit: ok=%v known=%v, want unknown", ok, known)
	}
	if ok, known := evaluateDirRule(many, `r:^a0000$`, true); !ok || !known {
		t.Errorf("found within the limit: ok=%v known=%v, want yes", ok, known)
	}
}

func TestRemediationIsForItsOwnPlatform(t *testing.T) {
	s := proto.EnforceSetting{RemediateLinux: "l", RemediateWindows: "w", RemediateDarwin: "d"}
	for goos, want := range map[string]string{"linux": "l", "windows": "w", "darwin": "d", "freebsd": ""} {
		if got := remediationOn(goos, s); got != want {
			t.Errorf("%s: %q, want %q", goos, got, want)
		}
	}
}
