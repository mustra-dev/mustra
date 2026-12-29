package anomaly

import "time"

// Time of day. A server that backs up at night and a laptop that is busy at
// noon are both normal, and one band wide enough for the whole day hides a
// night that looks like a working day. So the day has four parts, each with
// a baseline of its own once there is enough history for it.
//
// The day is the endpoint's own: the zone it reports, because its load
// follows its users and its local cron, not the server's clock.

// Part is a quarter of the endpoint's local day.
type Part int

const (
	WholeDay  Part = -1
	Night     Part = 0 // 00:00-06:00
	Morning   Part = 1 // 06:00-12:00
	Afternoon Part = 2 // 12:00-18:00
	Evening   Part = 3 // 18:00-24:00
	PartCount      = 4
	PartHours      = 24 / PartCount
)

// MinPartHours is how many hourly medians a part needs before it is
// considered: eight full days of it.
const MinPartHours = 48

// PartSlack is how many of a part's own hours may lie outside its band when
// it is first used. A job that runs every Sunday night is outside the band
// of its nights; judging it there would open an anomaly each Sunday that
// the whole day never opened, on every endpoint that has one. Such a part
// stays with the whole-day band.
const PartSlack = 1

// String is how a part is stored and sent; the whole day is "".
func (p Part) String() string {
	switch p {
	case Night:
		return "night"
	case Morning:
		return "morning"
	case Afternoon:
		return "afternoon"
	case Evening:
		return "evening"
	}
	return ""
}

// PartAt is the part of the day at t, on a clock offset from UTC by offset.
func PartAt(t time.Time, offset time.Duration) Part {
	return Part(t.UTC().Add(offset).Hour() / PartHours)
}

// Fits reports whether a part's own hours are quiet against its own band,
// which they must be before the part is used. The server decides the same
// thing in SQL; this is the reference the integration test holds it to.
func (m Metric) Fits(b Baseline, hourly []float64) bool {
	band, outside := m.Band(b), 0
	for _, v := range hourly {
		if (m.High && v > band.Hi) || (m.Low && v < band.Lo) {
			outside++
		}
	}
	return b.Hours >= MinPartHours && outside <= PartSlack
}

// Profile is what an endpoint is judged against for one metric: its
// whole-day baseline and those of the parts in use.
type Profile struct {
	Day    Baseline
	Parts  map[Part]Baseline
	Offset time.Duration // the endpoint's clock, from UTC
}

// At is the baseline that judges a value taken at t.
func (p Profile) At(t time.Time) (Baseline, Part) {
	if len(p.Parts) > 0 {
		part := PartAt(t, p.Offset)
		if b, ok := p.Parts[part]; ok {
			return b, part
		}
	}
	return p.Day, WholeDay
}
