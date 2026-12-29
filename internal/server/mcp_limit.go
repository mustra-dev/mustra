package server

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// A model in a loop calls tools as fast as they answer, and each call reads
// the whole fleet's data or puts a request in front of a person. The limits
// are per API token (per user for a signed-in session), far above what a
// conversation needs, and counted by each server process on its own.
const (
	mcpReadsPerMinute    = 120
	mcpRequestsPerMinute = 10
)

// callLimiter allows each key a number of calls a minute, all at once if it
// likes, earned back evenly.
type callLimiter struct {
	mu   sync.Mutex
	keys map[string]*callBudget
}

type callBudget struct {
	left float64
	at   time.Time
}

// take uses one of key's perMinute calls, or says how long until the next.
func (l *callLimiter) take(key string, perMinute int, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	perSecond := float64(perMinute) / 60
	b := l.keys[key]
	if b == nil {
		// A key idle for a minute has its whole budget back, which is what
		// one never seen has: drop those, so the map holds only the active.
		for k, old := range l.keys {
			if now.Sub(old.at) > time.Minute {
				delete(l.keys, k)
			}
		}
		if l.keys == nil {
			l.keys = map[string]*callBudget{}
		}
		b = &callBudget{left: float64(perMinute), at: now}
		l.keys[key] = b
	}
	b.left = min(float64(perMinute), b.left+max(now.Sub(b.at).Seconds(), 0)*perSecond)
	b.at = now
	if b.left < 1 {
		return time.Duration((1 - b.left) / perSecond * float64(time.Second))
	}
	b.left--
	return 0
}

// mcpCaller names who a call counts against.
func mcpCaller(ctx context.Context) string {
	if tok, ok := auth.Token(ctx); ok {
		return "token " + tok.ID
	}
	if u := auth.CurrentUser(ctx); u != nil {
		return "user " + u.Username
	}
	return ""
}

// mcpOverLimit answers a call past the caller's limit with a tool error the
// model can read and wait out, or nil when the call may go ahead.
func (s *Server) mcpOverLimit(ctx context.Context, t mcpTool) any {
	kind, perMinute, what := "read", mcpReadsPerMinute, "tool calls"
	if t.Action {
		kind, perMinute, what = "request", mcpRequestsPerMinute, "requests for approval"
	}
	wait := s.mcpCalls.take(kind+" "+mcpCaller(ctx), perMinute, time.Now())
	if wait == 0 {
		return nil
	}
	return mcpToolError(fmt.Sprintf("over the limit of %d %s a minute; nothing was done. Wait %d seconds before calling again.",
		perMinute, what, int(math.Ceil(wait.Seconds()))))
}
