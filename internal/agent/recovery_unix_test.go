//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryCronFile(t *testing.T) {
	args := recoverArgs("/opt/mustra-agent/mustra-agent.lkg", "/opt/mustra-agent/mustra-agent", "/var/lib/it's here")
	const stock = "# min\thour\n*/15\t*\t*\t*\t*\trun-parts /etc/periodic/15min\n"
	for _, tc := range []struct {
		name    string
		busybox bool
		dirs    []string
		crontab string
		want    string // path under the root; empty for a refusal
	}{
		{"cron.d", false, []string{"etc/cron.d"}, "", recoverCron},
		{"no cron at all", false, nil, "", ""},
		{"alpine", true, []string{"etc/periodic/15min"}, stock, recoverPeriodic},
		// BusyBox never reads /etc/cron.d, whoever created it.
		{"alpine with a cron.d", true, []string{"etc/periodic/15min", "etc/cron.d"}, stock, recoverPeriodic},
		{"alpine, line commented out", true, []string{"etc/periodic/15min", "etc/cron.d"}, "#*/15 * * * * run-parts /etc/periodic/15min\n  # run-parts /etc/periodic/15min\n", ""},
		{"busybox without periodic", true, []string{"etc/cron.d"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, d := range append(tc.dirs, "etc/crontabs") {
				if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "etc/crontabs/root"), []byte(tc.crontab), 0o600); err != nil {
				t.Fatal(err)
			}
			path, content, mode, err := recoveryCronFile(root, tc.busybox, args)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("want an error, got %s", path)
				}
				return
			}
			if err != nil || path != filepath.Join(root, tc.want) {
				t.Fatalf("got %q, %v; want %s", path, err, tc.want)
			}
			if !strings.Contains(content, shellJoin(args)) {
				t.Errorf("the job does not run the recovery command: %q", content)
			}
			if script := strings.HasPrefix(content, "#!/bin/sh\n"); script != tc.busybox || script != (mode&0o111 != 0) {
				t.Errorf("mode %v for %q", mode, content)
			}
		})
	}
}
