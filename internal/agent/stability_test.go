package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// fakeSystem stands in for a log and a service manager.
type fakeSystem struct {
	log      []stabilityEvent
	counters map[string]uint64
	boot     time.Time
	bootID   string
	fail     error
	capped   bool
}

func (f *fakeSystem) sources(logFromBoot bool) stabilitySources {
	return stabilitySources{
		crashes: func(_ context.Context, from, to time.Time, _ map[string]int64) (stabilityReading, error) {
			r := stabilityReading{Source: "test", Capped: f.capped}
			for _, e := range f.log {
				if e.At.After(from) && !e.At.After(to) {
					r.Events = append(r.Events, e)
				}
			}
			return r, f.fail
		},
		restarts: func(context.Context, time.Time, time.Time) (stabilityReading, error) {
			c := map[string]uint64{}
			for k, v := range f.counters {
				c[k] = v
			}
			return stabilityReading{Source: "test", Counters: c}, f.fail
		},
		bootID: func() string { return f.bootID }, bootTime: func(context.Context) time.Time { return f.boot }, logFromBoot: logFromBoot,
	}
}

// restarted is the collector as a new agent process finds it: with nothing
// but the saved state.
func (c *stabilityCollector) restarted(t *testing.T) *stabilityCollector {
	t.Helper()
	raw, err := json.Marshal(c.state)
	if err != nil {
		t.Fatal(err)
	}
	n := &stabilityCollector{src: c.src}
	if err := json.Unmarshal(raw, &n.state); err != nil {
		t.Fatal(err)
	}
	return n
}

func counts(i proto.StabilityInfo) string {
	show := func(n *int, hours int) string {
		if n == nil {
			return "n/a"
		}
		return fmt.Sprintf("%d/%dh", *n, hours)
	}
	return show(i.Crashes, i.CrashesHours) + " " + show(i.ServiceRestarts, i.RestartsHours)
}

func TestStabilityCountsOnce(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)
	f := &fakeSystem{boot: now.Add(-100 * time.Hour), bootID: "a", counters: map[string]uint64{"web": 7}}
	f.log = []stabilityEvent{{now.Add(-30 * time.Hour), "old"}, {now.Add(-2 * time.Hour), "app"}, {now.Add(-time.Hour), "app"}}
	c := &stabilityCollector{src: f.sources(true)}
	ctx := context.Background()
	step := func(d time.Duration, want, why string) proto.StabilityInfo {
		t.Helper()
		now = now.Add(d)
		got := c.collect(ctx, now)
		if counts(got) != want {
			t.Errorf("%s: %s, want %s", why, counts(got), want)
		}
		return got
	}
	// The seven restarts from before the agent looked have no time, so they
	// are where counting starts.
	step(0, "2/24h 0/0h", "first look")
	step(15*time.Minute, "2/24h 0/0h", "nothing new")
	c = c.restarted(t)
	step(15*time.Minute, "2/24h 0/0h", "after the agent restarted")
	f.log = append(f.log, stabilityEvent{now.Add(time.Minute), "db"})
	f.counters = map[string]uint64{"web": 9, "queue": 1}
	got := step(15*time.Minute, "3/24h 3/0h", "one crash and three restarts")
	if want := []proto.StabilityCount{{Name: "app", Count: 2}, {Name: "db", Count: 1}}; !reflect.DeepEqual(got.CrashPrograms, want) {
		t.Errorf("programs %+v", got.CrashPrograms)
	}
	if want := []proto.StabilityCount{{Name: "web", Count: 2}, {Name: "queue", Count: 1}}; !reflect.DeepEqual(got.RestartedServices, want) {
		t.Errorf("services %+v", got.RestartedServices)
	}
	f.counters = map[string]uint64{"web": 1}
	step(15*time.Minute, "3/24h 4/1h", "a counter that was reset")
	f.bootID, f.boot, f.counters = "b", now, map[string]uint64{"web": 2}
	step(15*time.Minute, "3/24h 6/1h", "after a reboot everything counted is new")
	// A look that fails says so, and the next one catches up.
	f.log = append(f.log, stabilityEvent{now.Add(time.Minute), "late"})
	f.fail = errors.New("log\nbusy")
	if got := step(15*time.Minute, "n/a n/a", "a failed look"); got.CrashesUnavailable != "logbusy" || got.CrashPrograms != nil {
		t.Errorf("reason %+v", got)
	}
	f.fail = nil
	step(15*time.Minute, "4/24h 6/1h", "caught up")
	for range 22 {
		now = now.Add(time.Hour)
		c.collect(ctx, now)
	}
	step(time.Hour, "2/24h 6/24h", "the first two crashes left the window")
	step(20*time.Hour, "0/24h 0/24h", "and then the rest")
}

func TestStabilityStartsOver(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	// A machine started three hours ago: the journal may have started with
	// it, so the first look vouches for three hours and no more.
	f := &fakeSystem{boot: now.Add(-3 * time.Hour), bootID: "a", counters: map[string]uint64{"web": 2}}
	c := &stabilityCollector{src: f.sources(true)}
	if got := counts(c.collect(ctx, now)); got != "0/3h 2/3h" {
		t.Errorf("just started: %s", got)
	}
	// Windows and macOS keep their records across a start.
	c = &stabilityCollector{src: f.sources(false)}
	if got := counts(c.collect(ctx, now)); got != "0/24h 2/3h" {
		t.Errorf("records that outlast a start: %s", got)
	}
	// An agent that was off for two days knows nothing of the last one.
	f.boot = now.Add(-100 * time.Hour)
	c = &stabilityCollector{src: f.sources(true)}
	c.collect(ctx, now)
	f.counters = map[string]uint64{"web": 50}
	if got := counts(c.collect(ctx, now.Add(48*time.Hour))); got != "0/24h 0/0h" {
		t.Errorf("after two days away: %s", got)
	}
	// The clock set back: nothing is counted again.
	f.log = []stabilityEvent{{now.Add(-time.Hour), "app"}}
	if got := counts(c.collect(ctx, now)); got != "0/0h 0/0h" {
		t.Errorf("clock set back: %s", got)
	}
	// A boot time that is not known vouches for nothing.
	f.boot = time.Time{}
	c = &stabilityCollector{src: f.sources(true)}
	if got := counts(c.collect(ctx, now)); got != "0/0h 0/0h" {
		t.Errorf("unknown boot: %s", got)
	}
	// A source that never worked must not leave a position to count from.
	f = &fakeSystem{boot: now.Add(-100 * time.Hour), fail: errors.New("no"), counters: map[string]uint64{"web": 50}}
	c = &stabilityCollector{src: f.sources(true)}
	c.collect(ctx, now)
	f.fail = nil
	if got := counts(c.collect(ctx, now.Add(time.Hour))); got != "0/24h 0/0h" && got != "0/23h 0/0h" {
		t.Errorf("a source that starts working: %s", got)
	}
}

func TestStabilityBounds(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f := &fakeSystem{boot: now.Add(-100 * time.Hour), capped: true}
	for i := range 3 * stabilityMaxNames {
		f.log = append(f.log, stabilityEvent{now.Add(-30 * time.Minute), fmt.Sprintf("p%03d\x1b[31m%s", i, strings.Repeat("é", 100))})
	}
	c := &stabilityCollector{src: f.sources(true)}
	got := c.collect(context.Background(), now)
	if *got.Crashes != 3*stabilityMaxNames || !got.CrashesCapped || len(got.CrashPrograms) != stabilityTop || got.CrashPrograms[0] != (proto.StabilityCount{Name: stabilityOther, Count: 2 * stabilityMaxNames}) {
		t.Errorf("%+v", got)
	}
	for _, p := range got.CrashPrograms {
		if len(p.Name) > 64 || strings.ContainsAny(p.Name, "\x1b\ufffd") {
			t.Errorf("name %q", p.Name)
		}
	}
	f.capped, f.log = false, nil
	if got := c.collect(context.Background(), now.Add(25*time.Hour)); got.CrashesCapped {
		t.Error("still a lower bound a day later")
	}
}

func TestStabilitySurvivesInTheStore(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := &Agent{store: st, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	rows, err := a.collectStability(context.Background()) // this machine's own
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	for _, r := range []struct {
		n      *int
		reason string
	}{{rows[0].Crashes, rows[0].CrashesUnavailable}, {rows[0].ServiceRestarts, rows[0].RestartsUnavailable}} {
		if (r.n == nil) != (r.reason != "") {
			t.Errorf("neither a count nor a reason: %+v", rows[0])
		}
	}
	if raw, err := st.LoadStability(); err != nil || !json.Valid(raw) {
		t.Errorf("saved %q %v", raw, err)
	}
	t.Logf("%s %q %q", counts(rows[0]), rows[0].CrashesUnavailable, rows[0].RestartsUnavailable)
}

// The systemctl and journalctl shapes were recorded on Debian 13 with names
// replaced; the kernel lines are the kernel's own formats (fault.c, traps.c).
func TestLinuxStabilityParsers(t *testing.T) {
	c, ok := parseNRestarts("NRestarts=0\nId=ssh.service\n\nNRestarts=4\nId=web@1.service\n\nId=x.service\nNRestarts=\n")
	if !ok || !reflect.DeepEqual(c, map[string]uint64{"web@1": 4}) {
		t.Errorf("NRestarts: %v %v", c, ok)
	}
	if _, ok := parseNRestarts("Id=ssh.service\n\nId=web.service\n"); ok {
		t.Error("a systemd without NRestarts read as zero restarts")
	}
	for msg, want := range map[string]string{
		"app[1234]: segfault at 0 ip 000055d0c0de1139 sp 00007ffd2f3b5c10 error 6 in app[1139,55d0c0de1000+1000] likely on CPU 2 (core 2, socket 0)": "app",
		"traps: my app[99] general protection fault ip:7f1c2a sp:7ffd10 error:0 in libc.so.6[7f1c28+155000]":                                         "my app",
		"traps: jit[7] trap invalid opcode ip:55 sp:7f error:0 in jit[55+1000]":                                                                      "jit",
		"app[42]: unhandled level 2 translation fault (11) at 0x00000000, esr 0x92000046, in app[aaaad0+1000]":                                       "app",
		"eth0: link up":                              "",
		"audit: type=1400 app[1]: denied":            "",
		"systemd[1]: Started web.service - A thing.": "",
	} {
		if got, _ := kernelCrashName(msg); got != want {
			t.Errorf("%.40s: %q, want %q", msg, got, want)
		}
	}
	at, v, ok := journalEntry([]byte(`{"__REALTIME_TIMESTAMP":"1798547048228967","COREDUMP_COMM":"app","_BOOT_ID":"6b"}`), "COREDUMP_COMM")
	if !ok || v != "app" || at.UnixMicro() != 1798547048228967 {
		t.Errorf("journal entry: %v %q %v", at, v, ok)
	}
	if _, v, ok := journalEntry([]byte(`{"__REALTIME_TIMESTAMP":"1","MESSAGE":[27,91]}`), "MESSAGE"); !ok || v != "" {
		t.Errorf("a message that is not text: %q %v", v, ok)
	}
}

// Written from Microsoft's event schema and message tables, not recorded on
// Windows.
func TestWindowsStabilityEvents(t *testing.T) {
	event := func(id int, data string) winEvent {
		t.Helper()
		ev, err := parseEventXML(fmt.Sprintf(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='x'/><EventID Qualifiers='0'>%d</EventID><TimeCreated SystemTime='2026-12-01T10:00:00.1234567Z'/><EventRecordID>5</EventRecordID></System><EventData>%s</EventData></Event>`, id, data))
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	classic := event(1000, `<Data>app.exe</Data><Data>1.0.0.0</Data><Data>65a1</Data><Data>ntdll.dll</Data><Data>C:\Users\someone\app.exe</Data>`)
	if e, ok := windowsCrash(classic); !ok || e.Name != "app.exe" || e.At.IsZero() {
		t.Errorf("classic: %+v %v", e, ok)
	}
	if e, ok := windowsCrash(event(1000, `<Data Name='AppName'>app.exe</Data><Data Name='AppVersion'>1</Data>`)); !ok || e.Name != "app.exe" {
		t.Errorf("with names: %+v %v", e, ok)
	}
	restart := `<Data Name='param1'>Print Spooler</Data><Data Name='param2'>2</Data><Data Name='param3'>60000</Data><Data Name='param4'>%s</Data><Data Name='param5'>Restart the service</Data>`
	if e, ok := windowsRestart(event(7031, fmt.Sprintf(restart, "1"))); !ok || e.Name != "Print Spooler" {
		t.Errorf("restart: %+v %v", e, ok)
	}
	if _, ok := windowsRestart(event(7031, fmt.Sprintf(restart, "0"))); ok {
		t.Error("a service that was left stopped counted as restarted")
	}
	at := time.Date(2026, 12, 1, 12, 0, 0, 5e6, time.FixedZone("", 3600))
	if got := windowsSpan(at, at.Add(time.Minute)); got != "TimeCreated[@SystemTime>'2026-12-01T11:00:00.005Z' and @SystemTime<='2026-12-01T11:01:00.005Z']" {
		t.Error(got)
	}
}

// Written from the documented .ips header and launchctl's output, not
// recorded on a Mac.
func TestMacStabilityParsers(t *testing.T) {
	e, ok := diagnosticReport([]byte(`{"app_name":"App","timestamp":"2026-12-01 10:00:00.00 -0800","app_version":"1.0","bug_type":"309","os_version":"macOS 15.1 (24B83)","name":"App","incident_id":"0D6B"}` + "\n"))
	if !ok || e.Name != "App" || !e.At.Equal(time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)) {
		t.Errorf("%+v %v", e, ok)
	}
	if _, ok := diagnosticReport([]byte(`{"name":"App","timestamp":"2026-12-01 10:00:00.00 -0800","bug_type":"298"}`)); ok {
		t.Error("a report that is not a crash was counted")
	}
	for raw, want := range map[string]string{
		"system/org.example.d = {\n\tactive count = 1\n\tstate = running\n\n\truns = 4\n\tpid = 88\n\tlast exit code = 1\n}": "3 true",
		"\truns = 0\n":    "0 true",
		"state = running": "0 false",
	} {
		if n, ok := launchdRestarts(raw); fmt.Sprint(n, ok) != want {
			t.Errorf("%q: %d %v", raw, n, ok)
		}
	}
}
