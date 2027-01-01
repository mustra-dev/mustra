package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func fakeAPK(t *testing.T) (log string) {
	t.Helper()
	old := apkInstalledDB
	apkInstalledDB = filepath.Join(t.TempDir(), "installed")
	t.Cleanup(func() { apkInstalledDB = old })
	if err := os.WriteFile(apkInstalledDB, []byte(apkDBFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	log = fakeAptSystem(t, map[string]string{"apk": `case "$*" in *gone*) echo "ERROR: Package 'gone' not found."; exit 1 ;; esac`})
	dpkgStatus = filepath.Join(t.TempDir(), "none")
	return log
}

// apk, like pkg, does nothing at all when one name is not installed: a package
// removed since the job was made kept every other update out.
func TestARemovedPackageDoesNotKeepTheOthersOut(t *testing.T) {
	log := fakeAPK(t)
	res, err := applyLinux(t, "busybox-binsh", "gone")
	if err != nil || !slices.Equal(res.Skipped, []string{"gone"}) || len(res.Notes) != 1 {
		t.Errorf("apk: %+v, %v", res, err)
	}
	if got := aptCalls(t, log); got[len(got)-1] != "apk upgrade --no-progress busybox-binsh" {
		t.Errorf("ran %q", got)
	}
	// Without a name, apk upgrades everything.
	log = fakeAPK(t)
	if res, err = applyLinux(t, "gone"); err != nil || !slices.Equal(res.Skipped, []string{"gone"}) {
		t.Errorf("apk, only the removed one: %+v, %v", res, err)
	}
	if raw, _ := os.ReadFile(log); strings.Contains(string(raw), "upgrade") {
		t.Errorf("ran %s", raw)
	}

	pkg := func(names ...string) (patchApplyResult, []string, error) {
		log := fakeAptSystem(t, map[string]string{"pkg": `case "$1 $2" in
"query -e") exit 1 ;;
"query %n") echo curl; echo git ;;
upgrade*) case "$*" in *gone*) exit 1 ;; esac ;;
esac`})
		res, err := applyPatchesFreeBSD(t.Context(), names, func(string, string, int) {})
		return res, slices.DeleteFunc(aptCalls(t, log), func(c string) bool { return !strings.HasPrefix(c, "pkg upgrade") }), err
	}
	res, calls, err := pkg("curl", "gone")
	if err != nil || !slices.Equal(res.Skipped, []string{"gone"}) || !slices.Equal(calls, []string{"pkg upgrade -y curl"}) {
		t.Errorf("pkg: %+v %q %v", res, calls, err)
	}
	if res, calls, err = pkg("gone"); err != nil || !slices.Equal(res.Skipped, []string{"gone"}) || len(calls) != 0 {
		t.Errorf("pkg, only the removed one: %+v %q %v", res, calls, err)
	}
}
