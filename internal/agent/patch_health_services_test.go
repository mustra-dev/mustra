package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func noSleep(context.Context, time.Duration) error { return nil }

func TestWindowsServicesWatched(t *testing.T) {
	auto := winService{Name: "Spooler", Type: 0x110, State: 4, PID: 900, StartType: 2, Path: `C:\Windows\System32\spoolsv.exe`}
	with := func(f func(*winService)) winService { s := auto; f(&s); return s }
	units := map[string]unitState{}
	for name, s := range map[string]winService{
		"auto":     auto,
		"delayed":  with(func(s *winService) { s.Delayed = true }),
		"trigger":  with(func(s *winService) { s.Triggers = true }),
		"manual":   with(func(s *winService) { s.StartType = 3 }),
		"stopped":  with(func(s *winService) { s.State, s.PID = 1, 0 }),
		"unread":   with(func(s *winService) { s.Unread = true }),
		"per-user": with(func(s *winService) { s.Type = 0xe0 }),
		"modules":  with(func(s *winService) { s.Name = "TrustedInstaller" }),
		"crashed":  with(func(s *winService) { s.State, s.PID, s.ExitCode = 1, 0, 1067 }),
		"never":    with(func(s *winService) { s.State, s.PID, s.ExitCode = 1, 0, 1077 }),
		"manual-crashed": with(func(s *winService) {
			s.State, s.PID, s.ExitCode, s.StartType = 1, 0, 1067, 3
		}),
	} {
		units[name] = s.unit()
	}
	base := takeBaseline(units)
	if len(base.Watched) != 1 || !base.Watched["auto"].running() {
		t.Errorf("watched %v, want only the plain automatic one", base.Watched)
	}
	if !slices.Equal(base.Failed, []string{"crashed"}) {
		t.Errorf("already failed %v", base.Failed)
	}
	if got := units["crashed"].String(); got != "failed (exit code 1067)" {
		t.Errorf("described as %q", got)
	}
}

func winSvc(active string, pid uint32) unitState {
	return unitState{Load: "loaded", Active: active, File: "enabled", PID: pid}
}

func TestPatchHealthServiceStopped(t *testing.T) {
	base := takeBaseline(map[string]unitState{"AppSvc": winSvc("running", 10), "Dropped": {Active: "running", File: "enabled", OS: true}, "Gone": winSvc("running", 11)})
	sample, sleep, waited := sequence(map[string]unitState{"AppSvc": winSvc("stopped", 0)})
	h := &proto.PatchHealth{}
	if err := checkUnits(t.Context(), h, base, sample, sleep, true, "windows"); err != nil {
		t.Fatal(err)
	}
	if !h.Checked || len(h.Regressed) != 2 || h.Regressed[0].Unit != "AppSvc" || h.Regressed[0].Before != "running" ||
		h.Regressed[0].After != "stopped" || h.Regressed[1].After != "not installed" {
		t.Errorf("health %+v", h)
	}
	if *waited != unitSettleMax {
		t.Errorf("gave up after %s", *waited)
	}
	if uncheckedNote(h, nil) != "" {
		t.Error("a check that ran is noted as not done")
	}
}

// Neither Windows nor launchd counts restarts; the process id gives a crash
// loop away, and one restart by the update does not.
func TestPatchHealthCrashLoopByProcess(t *testing.T) {
	base := takeBaseline(map[string]unitState{"loop": winSvc("running", 1), "once": winSvc("running", 2)})
	var samples []map[string]unitState
	for n := uint32(0); n <= 14; n++ {
		once := uint32(50)
		if n > 1 {
			once = 51
		}
		loop := winSvc("running", 100+n)
		if n%3 == 1 {
			loop = winSvc("stopped", 0)
		}
		samples = append(samples, map[string]unitState{"loop": loop, "once": winSvc("running", once)})
	}
	sample, sleep, _ := sequence(samples...)
	h := &proto.PatchHealth{}
	if err := checkUnits(t.Context(), h, base, sample, sleep, true, "darwin"); err != nil {
		t.Fatal(err)
	}
	if len(h.Regressed) != 1 || h.Regressed[0].Unit != "loop" || h.Regressed[0].Restarts < unitCrashLoopRestarts {
		t.Errorf("regressed %+v", h.Regressed)
	}
}

// Off Linux an unreadable list is "not checked": no failure, and no pass.
func TestPatchHealthUnreadableIsNotChecked(t *testing.T) {
	base := takeBaseline(map[string]unitState{"AppSvc": winSvc("running", 10)})
	calls := 0
	sample := func(context.Context) (map[string]unitState, error) {
		if calls++; calls > 2 {
			return nil, errors.New("open service control manager: access denied")
		}
		return map[string]unitState{"AppSvc": winSvc("stopped", 0)}, nil
	}
	for goos, fails := range map[string]bool{"windows": false, "darwin": false, "linux": true} {
		calls = 0
		h := &proto.PatchHealth{}
		err := checkUnits(t.Context(), h, base, sample, noSleep, true, goos)
		if (err != nil) != fails || h.Checked || len(h.Regressed) != 0 || !strings.Contains(h.Unchecked, "access denied") {
			t.Errorf("%s: err %v, health %+v", goos, err, h)
		}
		if note := uncheckedNote(h, err); (note != "") == fails {
			t.Errorf("%s: note %q", goos, note)
		}
	}
	// A baseline that could not be read holds the job to nothing, before
	// and after a restart alike.
	h := &proto.PatchHealth{Unchecked: "x"}
	if err := checkUnits(t.Context(), h, healthBaseline{Unchecked: "x"}, sample, noSleep, false, "windows"); err != nil || h.Checked {
		t.Errorf("err %v, health %+v", err, h)
	}
}

const launchctlOutput = "PID\tStatus\tLabel\n" +
	"412\t0\tcom.example.keepalive\n" +
	"413\t0\tcom.example.atload\n" +
	"414\t0\tcom.example.periodic\n" +
	"415\t0\tcom.example.ondemand\n" +
	"-\t78\tcom.example.broken\n" +
	"-\t-9\tcom.example.killed\n" +
	"88\t0\tcom.apple.keepalive\n" +
	"89\t0\tcom.apple.atload\n" +
	"-\t1\tcom.apple.unread\n" +
	"90\t0\tapplication.com.example.App.1234.5678\n"

func TestLaunchdDaemonsWatched(t *testing.T) {
	units, err := parseLaunchctlList(launchctlOutput)
	if err != nil {
		t.Fatal(err)
	}
	installed, system := t.TempDir(), t.TempDir()
	write := func(dir, file, label, keys string) {
		body := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>` + label + `</string>` + keys + `</dict></plist>`
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const atLoad, keep = `<key>RunAtLoad</key><true/>`, `<key>KeepAlive</key><true/>`
	write(installed, "keepalive.plist", "com.example.keepalive", keep) // not named for its label
	write(installed, "com.example.atload.plist", "com.example.atload", atLoad+`<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>`)
	write(installed, "com.example.periodic.plist", "com.example.periodic", atLoad+`<key>StartInterval</key><integer>300</integer>`)
	write(installed, "com.example.ondemand.plist", "com.example.ondemand", `<key>MachServices</key><dict><key>x</key><true/></dict>`)
	write(installed, "com.example.broken.plist", "com.example.broken", keep)
	write(system, "com.apple.keepalive.plist", "com.apple.keepalive", keep)
	write(system, "com.apple.atload.plist", "com.apple.atload", atLoad)
	if err := os.WriteFile(filepath.Join(installed, "garbage.plist"), []byte("<plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	jobs, apple, err := launchdJobs(installed, system, units)
	if err != nil {
		t.Fatal(err)
	}
	markLaunchdUnits(units, jobs, apple)
	base := takeBaseline(units)
	if got := regressionNames(base.Watched); !slices.Equal(got, []string{"com.apple.keepalive", "com.example.atload", "com.example.keepalive"}) {
		t.Errorf("watched %v", got)
	}
	if !base.Watched["com.apple.keepalive"].OS || base.Watched["com.example.keepalive"].OS {
		t.Error("which daemons are Apple's is wrong")
	}
	if !slices.Equal(base.Failed, []string{"com.example.broken"}) {
		t.Errorf("already failed %v", base.Failed)
	}
	if got := units["com.example.killed"].String(); got != "stopped (signal 9)" {
		t.Errorf("described as %q", got)
	}
	if _, _, err := launchdJobs(filepath.Join(installed, "none"), system, units); err == nil {
		t.Error("a missing directory reads as no daemons")
	}
	if _, err := parseLaunchctlList("PID\tStatus\tLabel\n"); err == nil {
		t.Error("an empty list reads as a list")
	}
}

func regressionNames(units map[string]unitState) []string {
	var names []string
	for n := range units {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}
