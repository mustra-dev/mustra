package agent

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shirou/gopsutil/v4/host"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The stability sensor: how many programs crashed and how many services
// were restarted by the service manager in the last 24 hours, by name. It
// never reads a dump, an argument or anything a program was working on.
//
// Each collection reads only what was logged since the one before. The
// position and the counts live in the agent's store, so a restart of the
// agent neither counts an event twice nor forgets the day so far. What a
// system does not record is reported as not available, never as zero: a
// baseline of false zeros would make the first real reading an anomaly.

const (
	stabilityWindow = 24 * time.Hour
	// stabilityMaxEvents and stabilityMaxBytes bound one read of a log.
	// Past them the counts are a lower bound, and say so.
	stabilityMaxEvents = 5000
	stabilityMaxLines  = 20000
	stabilityMaxBytes  = 16 << 20
	// stabilityMaxNames bounds the names kept for one hour; the rest are
	// counted together.
	stabilityMaxNames = 100
	stabilityTop      = 10
	// stabilitySettle leaves the last seconds to the next read: an event is
	// written a moment after the time it carries.
	stabilitySettle = 10 * time.Second
	stabilityOther  = "(other)"
)

type stabilityEvent struct {
	At   time.Time
	Name string
}

// stabilityReading is one look at a source. Either Events, those logged in
// the span asked for, or Counters, how often each service has been restarted
// since the system started (one that is missing stands at zero).
type stabilityReading struct {
	Source   string
	Events   []stabilityEvent
	Counters map[string]uint64
	Capped   bool
}

// stabilityStream is the saved state of one count.
type stabilityStream struct {
	Since  time.Time                `json:"since"`  // counted without a gap from here
	Cursor time.Time                `json:"cursor"` // and read up to here
	Hours  map[int64]map[string]int `json:"hours,omitempty"`
	// CappedAt is when a read last hit its limit.
	CappedAt time.Time         `json:"capped_at,omitzero"`
	Last     map[string]uint64 `json:"last,omitempty"`
	Boot     string            `json:"boot,omitempty"`
	// Seen are the macOS report files already counted, and when.
	Seen map[string]int64 `json:"seen,omitempty"`
}

type stabilityState struct {
	Crashes  stabilityStream `json:"crashes"`
	Restarts stabilityStream `json:"restarts"`
}

// stabilitySources is how this platform is read; tests put in their own.
type stabilitySources struct {
	crashes  func(ctx context.Context, from, to time.Time, seen map[string]int64) (stabilityReading, error)
	restarts func(ctx context.Context, from, to time.Time) (stabilityReading, error)
	bootID   func() string
	bootTime func(context.Context) time.Time
	// logFromBoot: the log may not reach back past the last start, so the
	// first read only vouches for the time since then.
	logFromBoot bool
}

type stabilityCollector struct {
	mu     sync.Mutex
	src    stabilitySources
	loaded bool
	state  stabilityState
}

func systemBootTime(ctx context.Context) time.Time {
	sec, err := host.BootTimeWithContext(ctx)
	if err != nil || sec == 0 {
		return time.Time{}
	}
	return time.Unix(int64(sec), 0)
}

func (a *Agent) collectStability(ctx context.Context) ([]proto.StabilityInfo, error) {
	c := &a.stability
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded {
		c.src = platformStability()
		raw, err := a.store.LoadStability()
		if err != nil {
			return nil, fmt.Errorf("load stability state: %w", err)
		}
		if len(raw) > 0 && json.Unmarshal(raw, &c.state) != nil {
			c.state = stabilityState{} // starts over, as on a new endpoint
		}
		c.loaded = true
	}
	info := c.collect(ctx, time.Now())
	raw, err := json.Marshal(c.state)
	if err == nil {
		err = a.store.SaveStability(raw)
	}
	if err != nil {
		return nil, fmt.Errorf("save stability state: %w", err)
	}
	return []proto.StabilityInfo{info}, nil
}

func (c *stabilityCollector) collect(ctx context.Context, now time.Time) proto.StabilityInfo {
	var info proto.StabilityInfo
	boot := c.src.bootTime(ctx)

	s := &c.state.Crashes
	s.prepare(now, boot, c.src.logFromBoot)
	to := now.Add(-stabilitySettle)
	if r, err := c.src.crashes(ctx, s.Cursor, to, s.Seen); err != nil {
		info.CrashesUnavailable = clipReason(err)
	} else {
		s.take(r, now, to)
		n, capped := s.total(now)
		info.Crashes, info.CrashesHours, info.CrashesCapped, info.CrashSource = &n, s.coverage(now), capped, r.Source
		info.CrashPrograms = s.top()
	}

	s = &c.state.Restarts
	fresh := s.stale(now)
	s.prepare(now, boot, c.src.logFromBoot)
	if r, err := c.src.restarts(ctx, s.Cursor, to); err != nil {
		info.RestartsUnavailable = clipReason(err)
		if fresh {
			*s = stabilityStream{} // still nothing to compare a counter with
		}
	} else {
		if r.Counters != nil {
			s.takeCounters(r, now, boot, c.src.bootID(), fresh)
		} else {
			s.take(r, now, to)
		}
		n, capped := s.total(now)
		info.ServiceRestarts, info.RestartsHours, info.RestartsCapped, info.RestartSource = &n, s.coverage(now), capped, r.Source
		info.RestartedServices = s.top()
	}
	return info
}

func clipReason(err error) string { return clipName(err.Error(), 200) }

// stale is true when the saved position says nothing about the last day:
// there is none, it is too old, or the clock has been set back behind it.
func (s *stabilityStream) stale(now time.Time) bool {
	return s.Cursor.IsZero() || now.Sub(s.Cursor) > stabilityWindow || s.Cursor.After(now)
}

// prepare drops what has left the window, and starts over when the saved
// position is of no use.
func (s *stabilityStream) prepare(now, boot time.Time, logFromBoot bool) {
	if s.stale(now) {
		setBack := s.Cursor.After(now)
		since := now.Add(-stabilityWindow)
		switch {
		case setBack || logFromBoot && boot.IsZero():
			since = now.Add(-stabilitySettle)
		case logFromBoot && boot.After(since) && boot.Before(now):
			since = boot
		}
		*s = stabilityStream{Since: since, Cursor: since, Seen: s.Seen}
	}
	for h := range s.Hours {
		if start := time.Unix(h, 0); !start.Add(time.Hour).After(now.Add(-stabilityWindow)) || start.After(now) {
			delete(s.Hours, h)
		}
	}
	for name, at := range s.Seen {
		if now.Sub(time.Unix(at, 0)) > 2*stabilityWindow {
			delete(s.Seen, name)
		}
	}
	if s.Seen == nil {
		s.Seen = map[string]int64{}
	}
}

func (s *stabilityStream) add(at time.Time, name string, n int) {
	if n <= 0 {
		return
	}
	h := at.Truncate(time.Hour).Unix()
	if s.Hours == nil {
		s.Hours = map[int64]map[string]int{}
	}
	names := s.Hours[h]
	if names == nil {
		names = map[string]int{}
		s.Hours[h] = names
	}
	if name = clipName(name, 64); name == "" {
		name = "(unknown)"
	}
	if _, known := names[name]; !known && len(names) >= stabilityMaxNames {
		name = stabilityOther
	}
	names[name] += n
}

func (s *stabilityStream) take(r stabilityReading, now, to time.Time) {
	for _, e := range r.Events {
		s.add(e.At, e.Name, 1)
	}
	if r.Capped {
		s.CappedAt = now
	}
	if to.After(s.Cursor) {
		s.Cursor = to
	}
}

// takeCounters adds what each counter rose by since the last look. A
// counter that fell was reset, so all of it is new.
func (s *stabilityStream) takeCounters(r stabilityReading, now, boot time.Time, bootID string, fresh bool) {
	last := s.Last
	switch {
	case fresh && !boot.IsZero() && boot.Before(now) && now.Sub(boot) < stabilityWindow:
		// Everything counted since the start happened within the window.
		last, s.Since = nil, boot
	case fresh:
		last, s.Since = r.Counters, now
	case bootID != s.Boot:
		last = nil
	}
	for name, n := range r.Counters {
		if prev := last[name]; n >= prev {
			n -= prev
		}
		s.add(now, name, int(min(n, 1<<20)))
	}
	if r.Capped {
		s.CappedAt = now
	}
	s.Last, s.Boot, s.Cursor = r.Counters, bootID, now
}

func (s *stabilityStream) total(now time.Time) (n int, capped bool) {
	for _, names := range s.Hours {
		for _, c := range names {
			n += c
		}
	}
	return n, !s.CappedAt.IsZero() && now.Sub(s.CappedAt) < stabilityWindow
}

func (s *stabilityStream) coverage(now time.Time) int {
	return int(max(0, min(now.Sub(s.Since), stabilityWindow)) / time.Hour)
}

func (s *stabilityStream) top() []proto.StabilityCount {
	sum := map[string]int{}
	for _, names := range s.Hours {
		for name, c := range names {
			sum[name] += c
		}
	}
	out := make([]proto.StabilityCount, 0, len(sum))
	for name, c := range sum {
		out = append(out, proto.StabilityCount{Name: name, Count: c})
	}
	slices.SortFunc(out, func(a, b proto.StabilityCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
	return out[:min(len(out), stabilityTop)]
}

// clipName keeps a name to one short printable line.
func clipName(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > most {
		s = strings.ToValidUTF8(s[:most], "")
	}
	return s
}

// programName is the file name of a program given by path.
func programName(s string) string {
	return s[strings.LastIndexAny(s, `/\`)+1:]
}

// --- Linux ------------------------------------------------------------------

// boundedLines runs a command and hands on its output line by line, up to
// the read limits. capped is true when there was more.
func boundedLines(ctx context.Context, line func([]byte), name string, args ...string) (capped bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	limited := &io.LimitedReader{R: out, N: stabilityMaxBytes}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 0; sc.Scan(); n++ {
		if n >= stabilityMaxLines {
			capped = true
			break
		}
		line(sc.Bytes())
	}
	scanErr := sc.Err()
	if capped || limited.N <= 0 || scanErr != nil {
		cancel()
		_ = cmd.Wait()
		return true, ctxErrUnlessCapped(scanErr)
	}
	return false, cmd.Wait()
}

// ctxErrUnlessCapped keeps a read error, except a line longer than the
// buffer, which only ends the read early.
func ctxErrUnlessCapped(err error) error {
	if errors.Is(err, bufio.ErrTooLong) {
		return nil
	}
	return err
}

// journalEntry reads one line of `journalctl -o json`: when, and one field.
// A field that is not text comes as an array and is left empty.
func journalEntry(line []byte, field string) (time.Time, string, bool) {
	var e map[string]json.RawMessage
	if json.Unmarshal(line, &e) != nil {
		return time.Time{}, "", false
	}
	var ts, v string
	if json.Unmarshal(e["__REALTIME_TIMESTAMP"], &ts) != nil {
		return time.Time{}, "", false
	}
	us, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return time.Time{}, "", false
	}
	_ = json.Unmarshal(e[field], &v)
	return time.UnixMicro(us), v, true
}

// kernelCrash is a kernel message about a program it is about to kill:
//
//	app[1234]: segfault at 0 ip ... error 4 in app[...]
//	traps: app[1234] general protection fault ip:... sp:... error:0
//	traps: app[1234] trap invalid opcode ip:... sp:... error:0
//	app[1234]: unhandled level 2 translation fault (11) at 0x... (arm64)
var kernelCrash = regexp.MustCompile(`^(?:traps: )?(.{1,16}?)\[\d+\]:? (?:segfault at |general protection|trap |unhandled )`)

func kernelCrashName(msg string) (string, bool) {
	m := kernelCrash.FindStringSubmatch(msg)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// parseNRestarts reads `systemctl show --property=Id,NRestarts`: one block
// per service. ok is false when systemd is too old to have the property.
func parseNRestarts(raw string) (counters map[string]uint64, ok bool) {
	counters = map[string]uint64{}
	for _, block := range strings.Split(raw, "\n\n") {
		id, n := "", uint64(0)
		for _, line := range strings.Split(block, "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch k {
			case "Id":
				id = v
			case "NRestarts":
				if parsed, err := strconv.ParseUint(v, 10, 32); err == nil {
					n, ok = parsed, true
				}
			}
		}
		if id != "" && n > 0 {
			counters[strings.TrimSuffix(id, ".service")] = n
		}
	}
	return counters, ok
}

// --- Windows ----------------------------------------------------------------

// windowsSpan is the XPath condition for events after from, up to to.
func windowsSpan(from, to time.Time) string {
	const layout = "2006-01-02T15:04:05.000Z"
	return fmt.Sprintf("TimeCreated[@SystemTime>'%s' and @SystemTime<='%s']", from.UTC().Format(layout), to.UTC().Format(layout))
}

// windowsCrash reads an Application Error 1000 event, whose first value is
// the program's file name.
func windowsCrash(ev winEvent) (stabilityEvent, bool) {
	if ev.ID != 1000 || len(ev.Values) == 0 {
		return stabilityEvent{}, false
	}
	return stabilityEvent{ev.At, programName(ev.Values[0])}, true
}

// windowsRestart reads a Service Control Manager 7031 event: a service ended
// unexpectedly, and param4 is what is done about it. 1 is SC_ACTION_RESTART.
func windowsRestart(ev winEvent) (stabilityEvent, bool) {
	if ev.ID != 7031 || ev.Data["param4"] != "1" {
		return stabilityEvent{}, false
	}
	return stabilityEvent{ev.At, ev.Data["param1"]}, true
}

// --- macOS ------------------------------------------------------------------

// diagnosticReport reads the first line of a macOS .ips report, a JSON
// header. Only crashes count (309, and 109 before macOS 12): the same
// folders hold hangs, high CPU use and other reports.
func diagnosticReport(header []byte) (stabilityEvent, bool) {
	var h struct {
		AppName   string `json:"app_name"`
		Name      string `json:"name"`
		Timestamp string `json:"timestamp"`
		BugType   string `json:"bug_type"`
	}
	if json.Unmarshal(header, &h) != nil || h.BugType != "309" && h.BugType != "109" {
		return stabilityEvent{}, false
	}
	at, err := time.Parse("2006-01-02 15:04:05 -0700", h.Timestamp) // takes a fraction too
	if err != nil {
		return stabilityEvent{}, false
	}
	return stabilityEvent{at, cmp.Or(h.AppName, h.Name)}, true
}

var launchdRuns = regexp.MustCompile(`(?m)^\s*runs = (\d+)\s*$`)

// launchdRestarts reads `launchctl print system/<label>`: how often the job
// has been started again after its first start.
func launchdRestarts(raw string) (uint64, bool) {
	m := launchdRuns.FindStringSubmatch(raw)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		return 0, false
	}
	return max(n, 1) - 1, true
}
