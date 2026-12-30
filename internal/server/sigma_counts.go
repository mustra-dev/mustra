package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/sigma"
)

// Sigma rules about more than one event ("| count()" and correlations). sigma.Counter keeps the numbers in memory; here
// they are written down once a minute and when the server stops, and read
// back when it starts. A server that is killed loses the last minute of
// counting at most, never a finding.

const sigmaCountSave = time.Minute

// sigmaCounter gives the counter the rules that are enabled now, and on the
// first load what was counted before the restart. loadDetectionRules calls
// it, one call at a time.
func (s *Server) sigmaCounter(ctx context.Context, rules map[string]*sigma.Rule) *sigma.Counter {
	if c := s.detect.counter; c != nil {
		c.SetRules(rules)
		return c
	}
	c := sigma.NewCounter()
	c.SetRules(rules)
	saved, err := s.store.SigmaCounts(ctx)
	if err != nil {
		s.logger.Warn("sigma rules that count events start from zero", "error", err)
	}
	for id, state := range saved {
		if err := c.Restore(id, state); err != nil {
			s.logger.Warn("a sigma rule that counts events starts from zero", "rule", id, "error", err)
		}
	}
	return c
}

func (s *Server) sigmaCountLoop(ctx context.Context) {
	t := time.NewTicker(sigmaCountSave)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return // Run saves once more, after the last event
		case <-t.C:
			s.saveSigmaCounts(ctx)
		}
	}
}

func (s *Server) saveSigmaCounts(ctx context.Context) {
	s.detect.mu.RLock()
	c := s.detect.counter
	s.detect.mu.RUnlock()
	if c == nil {
		return
	}
	states, err := c.Save()
	if err != nil {
		s.logger.Warn("save sigma counts", "error", err)
	}
	for id, state := range states {
		if err := s.store.SaveSigmaCount(ctx, id, state); err != nil {
			c.Dirty(id)
			s.logger.Warn("save sigma counts", "rule", id, "error", err)
		}
	}
	if n := c.Forgotten(); n > 0 {
		s.logger.Warn("sigma rules count more groups of events than there is room for; the quietest were forgotten", "groups", n)
	}
}

// countSummary describes a count that was reached, and the event that did it.
func countSummary(c *sigma.Count, h *sigma.Hit, last string) string {
	what := safeTruncate(c.What(), 300)
	if c.Field != "" {
		what = "different values of " + c.Field
	}
	if c.Endpoints {
		what = "endpoints"
	}
	out := fmt.Sprintf("%d %s in %s", h.Count, what, h.Last.Sub(h.First).Round(time.Second))
	if len(h.Rules) > 0 {
		names := make([]string, len(h.Rules))
		for i, r := range h.Rules {
			names[i] = safeTruncate(r.Rule, 100)
		}
		out = fmt.Sprintf("%s in %s", safeTruncate(strings.Join(names, ", then "), 500), h.Last.Sub(h.First).Round(time.Second))
	}
	for i, f := range c.By {
		v := ""
		if i < len(h.By) {
			v = h.By[i]
		}
		if v == "" {
			v = "(none)"
		}
		out += map[bool]string{true: " with ", false: ", "}[i == 0] + f + " " + safeTruncate(v, 200)
	}
	return out + "; last: " + strings.TrimSpace(last)
}
