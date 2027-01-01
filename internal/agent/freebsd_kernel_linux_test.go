package agent

import "testing"

// From FreeBSD 15 the base system is packages too, its kernel among them. A
// new one is not in use before a restart, and the job has to say so.
func TestANewFreeBSDKernelNeedsARestart(t *testing.T) {
	for name, c := range map[string]struct {
		installed, running, jailed string
		want                       bool
	}{
		"new kernel": {"15.0-RELEASE-p2", "15.0-RELEASE-p1", "0", true},
		"same":       {"15.0-RELEASE-p2", "15.0-RELEASE-p2", "0", false},
		"jail":       {"15.0-RELEASE-p2", "15.0-RELEASE-p1", "1", false},
		"no kernel":  {"", "15.0-RELEASE-p1", "0", false},
	} {
		fakeAptSystem(t, map[string]string{"pkg": "exit 0", "sysctl": "echo " + c.jailed,
			"freebsd-version": `case "$1" in -k) [ -n "` + c.installed + `" ] || exit 1; echo "` + c.installed + `" ;; -r) echo "` + c.running + `" ;; esac`})
		res, err := applyPatchesFreeBSD(t.Context(), nil, func(string, string, int) {})
		if err != nil || res.RebootRequired != c.want {
			t.Errorf("%s: restart %v, %v", name, res.RebootRequired, err)
		}
	}
	got := parsePkgVersion([]byte("FreeBSD-kernel-generic-15.0 < needs updating (remote has 15.0p2)\nFreeBSD-kernel-generic-dbg-15.0 < needs updating (remote has 15.0p2)\ncurl-8.9.1 < needs updating (remote has 8.10.0)\n"))
	if len(got) != 3 || !got[0].RestartRequired || got[1].RestartRequired || got[2].RestartRequired {
		t.Errorf("listed %+v", got)
	}
}
