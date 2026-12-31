package server

import (
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

func TestSharedIdentityIsToldFromRestarts(t *testing.T) {
	t0 := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	type report struct {
		start time.Duration // of the machine, before t0
		host  string
		after time.Duration // since the previous message
	}
	a, b, c := report{50 * time.Hour, "a", time.Minute}, report{3 * time.Hour, "b", time.Minute}, report{9 * time.Hour, "c", time.Minute}
	same, late, seldom := b, b, b
	same.host, late.after, seldom.after = "a", -30*time.Second, 25*time.Hour
	renamed, corrected := a, a
	renamed.host, corrected.start = "z", a.start+3*time.Minute
	repeat := func(n int, list ...report) (out []report) {
		for range n {
			out = append(out, list...)
		}
		return out
	}
	for name, x := range map[string]struct {
		reports []report
		want    int
	}{
		"one machine":                   {repeat(20, a), 0},
		"a new name in every network":   {repeat(20, a, renamed), 0},
		"a clock that is corrected":     {repeat(20, a, corrected), 0},
		"restarts":                      {[]report{a, a, c, c, b, b}, 0},
		"one late message":              {[]report{a, b, a, b, b, b, b}, 0},
		"delivered again":               {repeat(10, a, late), 0},
		"two machines":                  {repeat(10, a, b), 1},
		"two machines of one name":      {repeat(10, a, same), 1},
		"three machines":                {repeat(10, a, b, c), 1},
		"one reports more than the two": {repeat(10, a, a, a, b), 1},
		"weeks apart":                   {repeat(10, a, seldom), 0},
		"for more than a day":           {repeat(800, a, b), 2},
	} {
		t.Run(name, func(t *testing.T) {
			var d sharedIdentities
			at, got := t0, 0
			for _, r := range x.reports {
				at = at.Add(r.after)
				f := proto.Facts{AgentID: "agt-1", Hostname: r.host, Timestamp: at, UptimeSec: uint64(at.Sub(t0.Add(-r.start)) / time.Second)}
				if one, other, shared := d.see(f, at); shared {
					got++
					if one.at.Equal(other.at) {
						t.Errorf("the same machine twice: %+v", one)
					}
				}
			}
			if got != x.want {
				t.Errorf("announced %d times, want %d", got, x.want)
			}
		})
	}
	var d sharedIdentities
	for i, up := range []uint64{0, 1<<64 - 1, 0, 1 << 63} {
		if _, _, shared := d.see(proto.Facts{AgentID: "agt-1", Timestamp: t0, UptimeSec: up}, t0.Add(time.Duration(i)*time.Minute)); shared || len(d.agents) != 0 {
			t.Errorf("an uptime of %d was believed", up)
		}
	}
}

func TestSharedIdentityIsAnnounced(t *testing.T) {
	f := newMCPFixture(t)
	word, now := idgen.New("host-"), time.Now()
	for i := range 10 {
		at := now.Add(time.Duration(i) * time.Minute)
		facts := proto.Facts{AgentID: f.agent, Hostname: word, Timestamp: at, UptimeSec: uint64(i*60 + 86400*(1+i%2))}
		f.s.noteSharedIdentity(f.ctx, facts, at)
	}
	if n := alertsAbout(t, f.st, word); n != 1 {
		t.Errorf("%d alerts, want 1", n)
	}
}
