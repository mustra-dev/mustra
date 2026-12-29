package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

func TestCallLimiter(t *testing.T) {
	var l callLimiter
	now := time.Now()
	for i := range 60 {
		if w := l.take("a", 60, now); w != 0 {
			t.Fatalf("call %d waits %s", i, w)
		}
	}
	if w := l.take("a", 60, now); w <= 0 || w > time.Second {
		t.Errorf("the call past the limit waits %s, want up to a second", w)
	}
	if w := l.take("b", 60, now); w != 0 {
		t.Errorf("another caller waits %s", w)
	}
	if w := l.take("a", 60, now.Add(1100*time.Millisecond)); w != 0 {
		t.Errorf("a second later the caller still waits %s", w)
	}
	if w := l.take("a", 60, now.Add(-time.Hour)); w <= 0 {
		t.Error("a clock set back gave the budget back")
	}
	l.take("c", 60, now.Add(3*time.Minute))
	if len(l.keys) != 1 {
		t.Errorf("%d callers remembered, want only the active one", len(l.keys))
	}
}

// The limit is each token's own, and filing requests has a tighter one than
// reading, so a client that has used it up can still look things up.
func TestMCPCallsAreLimitedPerToken(t *testing.T) {
	s := &Server{}
	as := func(token string) context.Context {
		return auth.WithToken(context.Background(), nil, &auth.TokenInfo{ID: token})
	}
	read, action := mcpTool{Name: "list"}, mcpTool{Name: "request", Action: true}
	for range mcpRequestsPerMinute {
		if res := s.mcpOverLimit(as("one"), action); res != nil {
			t.Fatalf("refused within the limit: %v", res)
		}
	}
	res, _ := json.Marshal(s.mcpOverLimit(as("one"), action))
	if !strings.Contains(string(res), "requests for approval a minute") || !strings.Contains(string(res), `"isError":true`) {
		t.Errorf("past the limit: %s", res)
	}
	if s.mcpOverLimit(as("one"), read) != nil {
		t.Error("the token can no longer read either")
	}
	if s.mcpOverLimit(as("two"), action) != nil {
		t.Error("another token is held to the first one's limit")
	}
}
