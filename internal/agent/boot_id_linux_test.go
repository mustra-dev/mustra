package agent

import (
	"context"
	"testing"
	"time"
)

func TestRestartedSince(t *testing.T) {
	oldID, oldUp := hostBootID, hostUptime
	t.Cleanup(func() { hostBootID, hostUptime = oldID, oldUp })
	id, up := "b", uint64(500)
	hostBootID = func() string { return id }
	hostUptime = func(context.Context) (uint64, error) { return up, nil }
	for _, c := range []struct {
		name    string
		id      string
		mark    bootMark
		byClock bool
		want    bool
	}{
		{"same boot, clock moved", "b", bootMark{BootID: "b", Process: "old"}, true, false},
		{"next boot, clock was ahead", "b", bootMark{BootID: "a", Process: "old"}, false, true},
		{"same process", "", bootMark{Process: thisProcess}, true, false},
		{"no ID, up for less than before", "", bootMark{Process: "old", Uptime: 9000}, false, true},
		{"no ID, up for longer", "", bootMark{Process: "old", Uptime: 400}, true, true},
		{"from an older agent", "b", bootMark{}, true, true},
		{"from an older agent, still waiting", "b", bootMark{}, false, false},
	} {
		id = c.id
		if got := c.mark.restartedSince(context.Background(), c.byClock); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestProcessStartTicks(t *testing.T) {
	stat := "1 (a) b) S 0 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 4711 99 88"
	if got := processStartTicks(stat); got != "4711" {
		t.Errorf("got %q", got)
	}
	for _, s := range []string{"", ")", "1 (init) S 0"} {
		if got := processStartTicks(s); got != "" {
			t.Errorf("%q: got %q", s, got)
		}
	}
}

// A clock that was ahead when the job ended and was corrected by the restart
// left the job waiting for a restart it had had, until the server failed it.
func TestPatchCheckAfterRestartWithAWrongClock(t *testing.T) {
	fakeAptSystem(t, map[string]string{"apt-get": "", "apt-mark": "", "apt": "exit 0"})
	oldID := hostBootID
	t.Cleanup(func() { hostBootID = oldID })
	hostBootID = func() string { return "now" }
	ahead := time.Now().Add(5 * time.Hour)
	if res, left := verifyForTest(t, patchVerification{Names: []string{"demo"}, Saved: ahead, From: bootMark{BootID: "before"}}); len(res) != 1 || !res[0].OK || left != 0 {
		t.Errorf("restarted: reported %+v, %d left", res, left)
	}
	// Set forward without a restart, and the agent started again.
	if res, left := verifyForTest(t, patchVerification{Names: []string{"demo"}, From: bootMark{BootID: "now"}}); len(res) != 0 || left != 1 {
		t.Errorf("not restarted: reported %+v, %d left", res, left)
	}
}
