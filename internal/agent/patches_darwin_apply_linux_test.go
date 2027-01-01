package agent

import (
	"runtime"
	"slices"
	"strings"
	"testing"
)

// fakeSoftwareUpdate is macOS's softwareupdate, which installs by label and
// calls it a success when there is no such label.
func fakeSoftwareUpdate(t *testing.T, list string) (installed func() []string) {
	t.Helper()
	if runtime.GOARCH == "arm64" {
		t.Skip("macOS updates are left to the person there")
	}
	log := fakeAptSystem(t, map[string]string{"softwareupdate": `case "$1" in
-l) ` + list + ` ;;
-i) case "$2" in *-1*) echo "Done." ;; *) echo "$2: No such update"; echo "No updates are available." ;; esac ;;
esac`})
	return func() []string {
		return slices.DeleteFunc(aptCalls(t, log), func(c string) bool { return !strings.HasPrefix(c, "softwareupdate -i") })
	}
}

func applyDarwin(t *testing.T, names ...string) (patchApplyResult, error) {
	t.Helper()
	return applyPatchesDarwin(t.Context(), names, false, func(string, string, int) {})
}

func TestMacUpdatesByNameNeedTheListing(t *testing.T) {
	installed := fakeSoftwareUpdate(t, `echo "Can't connect to the Apple Software Update server."; exit 1`)
	res, err := applyDarwin(t, "Safari")
	if err == nil || !strings.Contains(err.Error(), "Can't connect to the Apple Software Update server") {
		t.Errorf("the list could not be read, and the job said %+v, %v", res, err)
	}
	if got := installed(); len(got) != 0 {
		t.Errorf("ran %q", got)
	}
}

const twoMacTools = `printf '%s\n' '* Label: Command Line Tools for Xcode-16.1' '	Title: Command Line Tools for Xcode, Version: 16.1, Size: 1KiB, Recommended: YES,' '* Label: Command Line Tools for Xcode-16.10' '	Title: Command Line Tools for Xcode, Version: 16.10, Size: 1KiB, Recommended: YES,'`

// Apple offers several versions of its command line tools under one title,
// and a title is all the console has to select by.
func TestMacUpdatesOfOneTitleAllInstall(t *testing.T) {
	installed := fakeSoftwareUpdate(t, twoMacTools)
	if _, err := applyDarwin(t, "Command Line Tools for Xcode"); err != nil {
		t.Fatal(err)
	}
	if got := installed(); len(got) != 2 {
		t.Errorf("ran %q", got)
	}
}

func TestMacUpdateNoLongerOffered(t *testing.T) {
	installed := fakeSoftwareUpdate(t, twoMacTools)
	res, err := applyDarwin(t, "Safari")
	if err != nil || !slices.Equal(res.Skipped, []string{"Safari"}) || len(res.Notes) != 1 {
		t.Errorf("got %+v, %v", res, err)
	}
	if got := installed(); len(got) != 0 {
		t.Errorf("ran %q", got)
	}
}
