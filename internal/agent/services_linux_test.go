package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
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

// A container, or a distribution on runit or s6, has no service manager the
// agent can read. That is said as it is, and logged once; it was an error at
// every collection.
func TestServicesWithoutAServiceManager(t *testing.T) {
	booted := systemdRunDir
	t.Cleanup(func() { systemdRunDir = booted })
	for name, c := range map[string]struct {
		tools       map[string]string
		systemd     bool
		unsupported bool
	}{
		"neither":                          {tools: map[string]string{}, unsupported: true},
		"systemctl, started by runit":      {tools: map[string]string{"systemctl": "echo not booted >&2; exit 1"}, unsupported: true},
		"OpenRC that did not start it":     {tools: map[string]string{"rc-status": "echo 'Runlevel: default'"}, unsupported: true},
		"OpenRC":                           {tools: map[string]string{"rc-status": "echo ' sshd [ started ]'"}},
		"systemd that does not answer now": {tools: map[string]string{"systemctl": "exit 1"}, systemd: true},
	} {
		t.Run(name, func(t *testing.T) {
			systemdRunDir = filepath.Join(t.TempDir(), "absent")
			if c.systemd {
				systemdRunDir = t.TempDir()
			}
			fakeAptSystem(t, c.tools)
			got, err := collectServicesLinux(t.Context())
			if errors.Is(err, errSensorUnsupported) != c.unsupported {
				t.Errorf("%+v %v", got, err)
			}
			if c.unsupported && !strings.Contains(err.Error(), "not supported here") {
				t.Errorf("it says %q", err)
			}
		})
	}

	var log bytes.Buffer
	a := &Agent{logger: slog.New(slog.NewTextHandler(&log, nil))}
	for range 3 {
		a.collectAndPublishSensor(t.Context(), proto.SensorServices, func(context.Context) (any, error) { return nil, errServicesUnsupported })
	}
	if n := strings.Count(log.String(), "\n"); n != 1 || strings.Contains(log.String(), "ERROR") {
		t.Errorf("%d lines in the log, want one that is no error:\n%s", n, log.String())
	}
}
