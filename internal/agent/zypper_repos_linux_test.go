package agent

import (
	"strings"
	"testing"
)

// What zypper 1.14 on Leap 15.6 prints when no repository answers: exit 106,
// and a list of updates with nothing in it.
func TestZypperWithoutRepositoriesIsNotUpToDate(t *testing.T) {
	const head = `echo "<?xml version='1.0'?><stream><message type=\"error\">Problem retrieving files from 'Main Repository'.</message>`
	const tail = `</stream>"; exit 106`
	fakeAptSystem(t, map[string]string{"zypper": head + `<update-status><update-list></update-list></update-status>` + tail})
	if got, err := collectPatchesZypper(t.Context()); err == nil || !strings.Contains(err.Error(), "Problem retrieving files from 'Main Repository'.") {
		t.Errorf("got %+v, %v", got, err)
	}
	// What the others offer is still true.
	fakeAptSystem(t, map[string]string{"zypper": head + `<update kind='package' name='less' edition='2' edition-old='1'/>` + tail})
	if got, err := collectPatchesZypper(t.Context()); err != nil || len(got) != 1 {
		t.Errorf("one repository away: %+v, %v", got, err)
	}
}
