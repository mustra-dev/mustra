package server

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Two machines with one agent identity, such as a disk that was cloned with
// the agent on it, take turns as one endpoint: its inventory flips between
// them, and a command reaches both. Their facts tell them apart by when each
// was started. One machine has a new start time after a restart and never goes
// back to an earlier one; two of them alternate. Names would not do: a clone
// may keep its name, and a laptop may get another in every network.

const (
	// sharedStartSlack is how far apart two reports of one start may be, with
	// a clock that is corrected in between.
	sharedStartSlack = 5 * time.Minute
	// sharedReturns is how many times an earlier start has to come back. One
	// time could be a message that was held up.
	sharedReturns = 3
	// sharedForget drops a start that has not been reported for this long, and
	// is how often the same endpoint is announced.
	sharedForget = 24 * time.Hour
	sharedStarts = 4 // remembered for each endpoint
)

type machineStart struct {
	at       time.Time // by the machine's clock
	host     string
	reported time.Time // by the broker's
}

type sharedIdentity struct {
	starts    []machineStart // the latest reported last
	returns   int
	announced time.Time
}

type sharedIdentities struct {
	mu     sync.Mutex
	agents map[string]*sharedIdentity
}

// see takes note of one facts message, and returns the two machines when it is
// time to announce that they share the identity.
func (d *sharedIdentities) see(f proto.Facts, reported time.Time) (one, other machineStart, shared bool) {
	if f.UptimeSec == 0 || f.UptimeSec > uint64(100*365*24*time.Hour/time.Second) || f.Timestamp.IsZero() {
		return one, other, false // it could not tell
	}
	now := machineStart{at: f.Timestamp.Add(-time.Duration(f.UptimeSec) * time.Second), host: safeTruncate(f.Hostname, 100), reported: reported}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.agents == nil {
		d.agents = map[string]*sharedIdentity{}
	}
	a := d.agents[f.AgentID]
	if a == nil {
		a = &sharedIdentity{}
		d.agents[f.AgentID] = a
	}
	if n := len(a.starts); n > 0 && !reported.After(a.starts[n-1].reported) {
		return one, other, false // delivered again, or late
	}
	kept, before := a.starts[:0], -1
	for _, s := range a.starts {
		if reported.Sub(s.reported) > sharedForget {
			continue
		}
		if s.at.Sub(now.at).Abs() <= sharedStartSlack {
			before = len(kept)
		}
		kept = append(kept, s)
	}
	last := len(kept) - 1
	switch {
	case before < 0:
		if len(kept) == sharedStarts {
			kept = append(kept[:0], kept[1:]...)
		}
		kept = append(kept, now)
	case before == last:
		kept[last] = now
	default:
		a.returns++
		kept = append(append(kept[:before], kept[before+1:]...), now)
	}
	a.starts = kept
	if len(kept) < 2 {
		a.returns = 0
	}
	if a.returns < sharedReturns || reported.Sub(a.announced) < sharedForget {
		return one, other, false
	}
	a.announced = reported
	return kept[len(kept)-2], now, true
}

// noteSharedIdentity announces two machines that report as one endpoint.
func (s *Server) noteSharedIdentity(ctx context.Context, f proto.Facts, reported time.Time) {
	one, other, shared := s.shared.see(f, reported)
	if !shared {
		return
	}
	s.logger.Warn("two machines use one agent identity", "agent_id", f.AgentID, "one", one.host, "other", other.host)
	who := fmt.Sprintf("%s and %s report", one.host, other.host)
	if one.host == other.host {
		who = fmt.Sprintf("Two machines named %s report", one.host)
	}
	s.notify(ctx, "warning", "Fleet", "Two machines use one agent identity: "+other.host, fmt.Sprintf(
		"%s as the same endpoint. One was started %s, the other %s. This happens when a disk is copied with the agent on it. "+
			"What is shown flips between them, and actions may reach both. On the copy, uninstall the agent and install it again.",
		who, one.at.UTC().Format("2006-01-02 15:04 UTC"), other.at.UTC().Format("2006-01-02 15:04 UTC")), "/endpoint/"+f.AgentID)
}
