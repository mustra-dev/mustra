package agent

import (
	"testing"
)

// systemd lists every unit another one mentions. A service that is not
// installed is not one of the endpoint's services, and must not read as one
// that is stopped.
func TestServicesThatAreNotInstalledAreNotListed(t *testing.T) {
	fakeAptSystem(t, map[string]string{"systemctl": `/bin/cat <<'EOF'
cron.service      loaded    active   running Regular background program processing daemon
ntpd.service      not-found inactive dead    ntpd.service
old.service       masked    inactive dead    old.service
removed.service   not-found active   running removed.service
EOF`})
	got, err := collectServicesLinux(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Name != "cron" || got[0].Status != "running" || got[1].Name != "old" || got[2].Name != "removed" {
		t.Errorf("%+v", got)
	}
}
