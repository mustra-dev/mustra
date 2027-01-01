package maintenance

import (
	"fmt"
	"strings"
	"time"
)

// Zone is the time zone a schedule is saved with: timezone as given, and UTC
// for none. "Local" is refused because it is whatever zone the server is in.
func Zone(timezone string) (string, error) {
	name := strings.TrimSpace(timezone)
	if name == "" {
		return "UTC", nil
	}
	if _, err := time.LoadLocation(name); err != nil || strings.EqualFold(name, "local") {
		return "", fmt.Errorf("unknown time zone %q: give a name such as Europe/Berlin or UTC", timezone)
	}
	return name, nil
}

// NextRun is when a daily or weekly schedule next runs, strictly after from:
// at timeOfDay ("HH:MM") on the clocks of timezone ("" is UTC). Each day has
// one start, also when clocks change: a time that day's clocks skip is as much
// later as they were moved, and of a time that comes twice only one counts.
// It is nil for "once", which does not repeat.
func NextRun(kind, timeOfDay string, weekday *int, timezone string, from time.Time) (*time.Time, error) {
	w := Window{Recurrence: Daily, Start: timeOfDay}
	switch kind {
	case Once:
		return nil, nil
	case Daily:
	case Weekly:
		if weekday == nil || *weekday < 0 || *weekday > 6 {
			return nil, fmt.Errorf("weekly schedule needs a weekday (0=Sunday..6=Saturday)")
		}
		w.Recurrence, w.Weekdays = Weekly, []int{*weekday}
	default:
		return nil, fmt.Errorf("unknown schedule kind: %q (want once, daily, or weekly)", kind)
	}
	if _, err := time.Parse("15:04", timeOfDay); err != nil {
		return nil, fmt.Errorf("time_of_day must be HH:MM (24-hour): %w", err)
	}
	var err error
	if w.Timezone, err = Zone(timezone); err != nil {
		return nil, err
	}
	next, ok := w.NextOpen(from.Add(time.Nanosecond))
	if !ok {
		return nil, fmt.Errorf("no next run for %s at %s in %s", kind, timeOfDay, w.Timezone)
	}
	next = next.UTC()
	return &next, nil
}
