package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Nothing on Alpine refreshes apk's index by itself, and apk version calls it
// a success to compare with none: an endpoint that lacked updates showed none.
func TestApkIndexIsRefreshedBeforeComparing(t *testing.T) {
	const pending = "echo 'busybox-binsh-1.37.0-r18 < 1.37.0-r20'"
	old := apkInstalledDB
	apkInstalledDB = filepath.Join(t.TempDir(), "installed")
	t.Cleanup(func() { apkInstalledDB = old; apkRefreshed.at = time.Time{} })
	if err := os.WriteFile(apkInstalledDB, []byte(apkDBFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	apk := func(update, version string) string {
		return fakeAptSystem(t, map[string]string{"apk": "case \"$*\" in *update*) " + update + ";; *) " + version + ";; esac"})
	}

	apkRefreshed.at = time.Time{}
	log := apk("touch \"$LOG.index\"", "[ -e \"$LOG.index\" ] && "+pending)
	// touch is not on the PATH a fake system has.
	if err := os.Symlink("/bin/touch", filepath.Join(filepath.Dir(log), "touch")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got, err := collectPatchesAPK(t.Context()); err != nil || len(got) != 1 {
			t.Fatalf("got %v %v", got, err)
		}
	}
	if n := strings.Count(strings.Join(aptCalls(t, log), "\n"), "update"); n != 1 {
		t.Errorf("refreshed %d times in a row", n)
	}

	const offline = "echo 'WARNING: updating and opening https://mirror.example/main: DNS lookup error'; exit 2"
	apkRefreshed.at = time.Time{}
	apk(offline, "echo Installed: Available:")
	if got, err := collectPatchesAPK(t.Context()); err == nil || !strings.Contains(err.Error(), "DNS lookup error") {
		t.Errorf("nothing to compare with, and it said %v %v", got, err)
	}
	apk(offline, pending)
	if got, err := collectPatchesAPK(t.Context()); err != nil || len(got) != 1 {
		t.Errorf("what the index it has names was lost: %v %v", got, err)
	}
}
