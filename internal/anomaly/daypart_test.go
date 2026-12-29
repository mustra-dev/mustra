package anomaly

import (
	"math/rand/v2"
	"testing"
	"time"
)

func TestPartAtUsesTheEndpointsClock(t *testing.T) {
	at := time.Date(2026, 11, 20, 23, 30, 0, 0, time.UTC)
	for _, c := range []struct {
		offset time.Duration
		want   Part
	}{
		{0, Evening},
		{time.Hour, Night},
		{-8 * time.Hour, Afternoon},
		{5*time.Hour + 30*time.Minute, Night},
		{10 * time.Hour, Morning},
		{-23 * time.Hour, Night},
	} {
		if got := PartAt(at, c.offset); got != c.want {
			t.Errorf("offset %v: %v, want %v", c.offset, got, c.want)
		}
	}
	// The instant decides, not the zone the time value happens to carry.
	if got := PartAt(at.In(time.FixedZone("x", 6*3600)), 0); got != Evening {
		t.Errorf("a zoned time: %v", got)
	}
}

// partsOf splits hourly medians as the server does: what fits is used.
func partsOf(m Metric, hourly []Sample, offset time.Duration) map[Part]Baseline {
	vals := map[Part][]float64{}
	for _, h := range hourly {
		p := PartAt(h.At, offset)
		vals[p] = append(vals[p], h.Value)
	}
	out := map[Part]Baseline{}
	for p, v := range vals {
		if b := Compute(v); m.Fits(b, v) {
			out[p] = b
		}
	}
	return out
}

func TestFits(t *testing.T) {
	m := cpu()
	flat := func(n, outliers int) []float64 {
		v := make([]float64, n)
		for i := range v {
			v[i] = 10
			if i < outliers {
				v[i] = 90
			}
		}
		return v
	}
	for _, c := range []struct {
		n, outliers int
		want        bool
	}{{MinPartHours - 1, 0, false}, {MinPartHours, 0, true}, {84, PartSlack, true}, {84, PartSlack + 1, false}} {
		v := flat(c.n, c.outliers)
		if got := m.Fits(Compute(v), v); got != c.want {
			t.Errorf("%d hours, %d outside: %v, want %v", c.n, c.outliers, got, c.want)
		}
	}
}

// A backup every night and a quiet day: the whole-day band has to be judged
// by its median, the parts know each. Load at noon like the night's is an
// anomaly, the night itself is not.
func TestEvaluateByPartOfTheDay(t *testing.T) {
	m := cpu()
	pr := Profile{Day: Baseline{Median: 40, MAD: 20, Hours: 336},
		Parts: map[Part]Baseline{Night: {Median: 70, MAD: 3, Hours: 84}, Afternoon: {Median: 15, MAD: 2, Hours: 84}}}
	run := func(p Profile, start time.Time) Decision {
		s := series(start, 3*time.Hour, func(time.Duration) float64 { return 70 })
		return Evaluate(m, p, s, nil, s[len(s)-1].At)
	}
	if d := run(pr, t0.Add(time.Hour)); d.Action != None {
		t.Errorf("the nightly backup opened an anomaly: %+v", d)
	}
	d := run(pr, t0.Add(13*time.Hour))
	if d.Action != Start || d.Part != Afternoon || d.Baseline.Median != 15 || d.Direction != High {
		t.Errorf("the night's load in the afternoon: %+v", d)
	}
	// Without parts, and in a part that is not in use, today's single band.
	if d := run(Profile{Day: pr.Day}, t0.Add(13*time.Hour)); d.Action != None {
		t.Errorf("whole-day band: %+v", d)
	}
	if b, part := pr.At(t0.Add(8 * time.Hour)); part != WholeDay || b != pr.Day {
		t.Errorf("a part not in use: %v %+v", part, b)
	}
	// On an endpoint eight hours behind UTC, 21:00 UTC is its afternoon.
	pr.Offset = -8 * time.Hour
	if d := run(pr, t0.Add(20*time.Hour)); d.Action != Start || d.Part != Afternoon {
		t.Errorf("another time zone: %+v", d)
	}
	// Crossing into a part where the value is normal closes nothing by
	// itself and opens nothing new; too little history still judges nothing.
	pr = Profile{Day: Baseline{Median: 15, Hours: MinBaselineHours - 1}, Parts: pr.Parts}
	if d := run(pr, t0.Add(13*time.Hour)); d.Action != None {
		t.Errorf("a learning endpoint was judged: %+v", d)
	}
}

// Upgrading must not raise a wave. A fleet of ordinary shapes, two weeks of
// it, is judged through its last day with the parts and without: the parts
// may not open anything on an endpoint the single band leaves alone.
func TestPartsRaiseNoWaveOnUpgrade(t *testing.T) {
	m := cpu()
	rng := rand.New(rand.NewPCG(1, 2))
	noise := func(sd float64) float64 { return rng.NormFloat64() * sd }
	busyHours := func(at time.Time, from, to int) bool { return at.Hour() >= from && at.Hour() < to }
	shapes := map[string]func(at time.Time) float64{
		"flat":         func(time.Time) float64 { return 5 + noise(1) },
		"noisy":        func(time.Time) float64 { return 40 + noise(12) },
		"office hours": func(at time.Time) float64 { return pick(busyHours(at, 9, 17), 45, 6) + noise(4) },
		"office hours, weekends off": func(at time.Time) float64 {
			return pick(busyHours(at, 9, 17) && at.Weekday()%6 != 0, 55, 5) + noise(4)
		},
		"nightly backup": func(at time.Time) float64 { return pick(busyHours(at, 1, 3), 85, 8) + noise(3) },
		"weekly job": func(at time.Time) float64 {
			return pick(at.Weekday() == time.Sunday && busyHours(at, 2, 5), 90, 8) + noise(3)
		},
		"job now and then": func(at time.Time) float64 {
			return pick(at.YearDay()%3 == 0 && busyHours(at, 13, 15), 80, 10) + noise(3)
		},
	}
	end := t0
	opened := func(pr Profile, s []Sample) bool {
		for at := end.Add(-24 * time.Hour); !at.After(end); at = at.Add(30 * time.Minute) {
			var win []Sample
			for _, x := range s {
				if x.At.After(at.Add(-6*time.Hour)) && !x.At.After(at) {
					win = append(win, x)
				}
			}
			if Evaluate(m, pr, win, nil, at).Action == Start {
				return true
			}
		}
		return false
	}
	used, before, after := 0, 0, 0
	for name, f := range shapes {
		for range 30 {
			var hourly []Sample
			for h := 14 * 24; h > 24; h-- {
				at := end.Add(-time.Duration(h) * time.Hour)
				vals := make([]float64, 12)
				for i := range vals {
					vals[i], _ = m.Clean(f(at.Add(time.Duration(i) * 5 * time.Minute)))
				}
				hourly = append(hourly, Sample{At: at, Value: Median(vals)})
			}
			day := make([]float64, len(hourly))
			for i, h := range hourly {
				day[i] = h.Value
			}
			last := series(end.Add(-30*time.Hour), 30*time.Hour, func(off time.Duration) float64 {
				v, _ := m.Clean(f(end.Add(-30*time.Hour + off)))
				return v
			})
			single := Profile{Day: Compute(day)}
			split := Profile{Day: single.Day, Parts: partsOf(m, hourly, 0)}
			used += len(split.Parts)
			was, is := opened(single, last), opened(split, last)
			if was {
				before++
			}
			if is {
				after++
			}
			if is && !was {
				t.Errorf("%s: the parts opened an anomaly the single band does not", name)
			}
		}
	}
	if used < 300 || after > before {
		t.Errorf("%d parts in use; %d endpoints with anomalies before, %d after", used, before, after)
	}
	t.Logf("%d parts in use; %d of %d endpoints with anomalies before, %d after", used, before, 30*len(shapes), after)
}

func pick(c bool, a, b float64) float64 {
	if c {
		return a
	}
	return b
}
