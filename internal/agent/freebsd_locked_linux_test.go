package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakePkg is FreeBSD's pkg with curl and git outdated, and curl locked.
func fakePkg(t *testing.T, locked string) string {
	t.Helper()
	return fakeAptSystem(t, map[string]string{"pkg": `case "$1" in
version) echo 'curl-8.9.1   <   needs updating (remote has 8.10.0)'
         echo 'git-2.45.0   <   needs updating (remote has 2.46.0)' ;;
query) [ "$2" = %n ] && { echo curl; echo git; exit 0; }
       [ -n "` + locked + `" ] || exit 1; echo "` + locked + `" ;;
esac`})
}

// pkg does not upgrade a locked package. Listed as pending, it would fail
// every patch job on the endpoint, as a held package on Debian would.
func TestALockedPackageIsNotPending(t *testing.T) {
	fakePkg(t, "curl")
	got, err := collectPatchesFreeBSD(t.Context())
	if err != nil || len(got) != 1 || got[0].Name != "git" {
		t.Errorf("%+v, %v", got, err)
	}
	fakePkg(t, "")
	if got, err = collectPatchesFreeBSD(t.Context()); err != nil || len(got) != 2 {
		t.Errorf("none locked: %+v, %v", got, err)
	}
}

func TestALockedPackageIsLeftAlone(t *testing.T) {
	upgrades := func(names ...string) (patchApplyResult, []string) {
		log := fakePkg(t, "curl")
		res, err := applyPatchesFreeBSD(t.Context(), names, func(string, string, int) {})
		if err != nil {
			t.Fatal(err)
		}
		return res, slices.DeleteFunc(aptCalls(t, log), func(c string) bool { return !strings.HasPrefix(c, "pkg upgrade") })
	}
	res, calls := upgrades("curl", "git")
	if !slices.Equal(calls, []string{"pkg upgrade -y git"}) || !slices.Equal(res.Skipped, []string{"curl"}) || len(res.Notes) != 1 {
		t.Errorf("one of two: %q %+v", calls, res)
	}
	// No name at all would mean everything.
	if res, calls = upgrades("curl"); len(calls) != 0 || !slices.Equal(res.Skipped, []string{"curl"}) {
		t.Errorf("only the locked one: %q %+v", calls, res)
	}
	if _, calls = upgrades(); !slices.Equal(calls, []string{"pkg upgrade -y"}) {
		t.Errorf("everything: %q", calls)
	}
}

// Another pkg or rpm at work is waited for, as another apt is.
func TestABusyPackageManagerIsWaitedFor(t *testing.T) {
	for _, out := range []string{
		"pkg: Cannot get an exclusive lock on a database, it is locked by another process",
		"pkg: Cannot get an advisory lock on a database, it is locked by another process",
		"error: can't create transaction lock on /var/lib/rpm/.rpm.lock (Resource temporarily unavailable)",
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		waited, tries := false, 0
		_, _ = runWithLockRetry(ctx, "installing", func(stage, _ string, _ int) { waited = waited || stage == "waiting" }, &tries,
			func() (string, error) { return out, errors.New("exit status 1") })
		cancel()
		if !waited {
			t.Errorf("not waited for: %s", out)
		}
	}
}
