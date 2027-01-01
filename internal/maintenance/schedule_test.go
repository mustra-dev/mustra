package maintenance

import (
	"testing"
	"time"
)

// runs is every start of a schedule from from until to.
func runs(t *testing.T, kind, clock string, weekday *int, zone, from, to string) []string {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	now, end, out := at(from, loc), at(to, loc), []string{}
	for {
		next, err := NextRun(kind, clock, weekday, zone, now)
		if err != nil {
			t.Fatal(err)
		}
		if !next.After(now) {
			t.Fatalf("next run %v is not after %v", next, now)
		}
		if next.After(end) {
			return out
		}
		out = append(out, next.Format("01-02 15:04"))
		now = *next
	}
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestNextRunFollowsTheZonesClocks(t *testing.T) {
	sunday := 0
	for name, c := range map[string]struct {
		kind, clock string
		weekday     *int
		zone        string
		from, to    string
		want        []string // UTC
	}{
		"evening across spring": {Daily, "22:00", nil, "Europe/Berlin", "2026-03-28 00:00", "2026-03-30 00:00",
			[]string{"03-28 21:00", "03-29 20:00"}},
		"weekly across autumn": {Weekly, "03:00", &sunday, "Europe/Berlin", "2026-10-18 00:00", "2026-10-26 00:00",
			[]string{"10-18 01:00", "10-25 02:00"}},
		// 02:30 does not exist on 29 March in Berlin: one run, at 03:30.
		"skipped hour": {Daily, "02:30", nil, "Europe/Berlin", "2026-03-28 00:00", "2026-03-31 00:00",
			[]string{"03-28 01:30", "03-29 01:30", "03-30 00:30"}},
		// 02:30 comes twice on 25 October in Berlin, 01:30 on 1 November in New York.
		"repeated hour, east": {Daily, "02:30", nil, "Europe/Berlin", "2026-10-24 00:00", "2026-10-27 00:00",
			[]string{"10-24 00:30", "10-25 01:30", "10-26 01:30"}},
		"repeated hour, west": {Daily, "01:30", nil, "America/New_York", "2026-10-31 00:00", "2026-11-03 00:00",
			[]string{"10-31 05:30", "11-01 05:30", "11-02 06:30"}},
		"half an hour":  {Daily, "02:15", nil, "Australia/Lord_Howe", "2026-10-03 12:00", "2026-10-05 12:00", []string{"10-03 15:45", "10-04 15:15"}},
		"utc as before": {Daily, "03:00", nil, "UTC", "2026-03-28 03:00", "2026-03-30 03:00", []string{"03-29 03:00", "03-30 03:00"}},
	} {
		if got := runs(t, c.kind, c.clock, c.weekday, c.zone, c.from, c.to); !same(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// A run that started a minute late, in the hour that comes twice, is not
// followed by another one in the second pass of that hour.
func TestNextRunAfterALateStartInTheRepeatedHour(t *testing.T) {
	late := time.Date(2026, 11, 1, 5, 31, 0, 0, time.UTC)
	next, err := NextRun(Daily, "01:30", nil, "America/New_York", late)
	if err != nil || !next.Equal(time.Date(2026, 11, 2, 6, 30, 0, 0, time.UTC)) {
		t.Errorf("next = %v, %v", next, err)
	}
}

func TestNextRunRefuses(t *testing.T) {
	day := 7
	for _, c := range []struct {
		kind, clock string
		weekday     *int
		zone        string
	}{
		{"hourly", "03:00", nil, ""}, {Daily, "", nil, ""}, {Daily, "25:00", nil, ""}, {Weekly, "03:00", nil, ""},
		{Weekly, "03:00", &day, ""}, {Daily, "03:00", nil, "Mars/Olympus"}, {Daily, "03:00", nil, "Local"},
		{Daily, "03:00", nil, "../../etc/passwd"}, {Monthly, "03:00", nil, ""},
	} {
		if next, err := NextRun(c.kind, c.clock, c.weekday, c.zone, time.Now()); err == nil {
			t.Errorf("%+v was accepted: %v", c, next)
		}
	}
	if next, err := NextRun(Once, "", nil, "", time.Now()); err != nil || next != nil {
		t.Errorf("once: %v, %v", next, err)
	}
}
