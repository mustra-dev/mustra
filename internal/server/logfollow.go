package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
	"github.com/mustra-dev/mustra/internal/store"
)

// Sigma rules about event logs (Windows channels, auditd, the Linux system log), server half.
//
// mustra does not collect these logs. The enabled rules about them go to the
// endpoints of their system instead, which read what the rules name and send
// the events that match (logfollow.go on the agent). Like integrity
// monitors, the set is pushed whenever it differs from what an endpoint
// reports, so one that was away catches up.

const (
	logFollowEvery = 5 * time.Minute
	// maxLogFollowMessage keeps the command inside the broker's 1 MiB, with
	// the third that base64 adds. It holds some thousands of rules.
	maxLogFollowMessage = 700 << 10
)

func (c *detectCache) rulesChanged() chan struct{} {
	c.kickOnce.Do(func() { c.kick = make(chan struct{}, 1) })
	return c.kick
}

// logRuleSystems are those with logs a rule can name.
var logRuleSystems = []string{"windows", "linux"}

// logRulesFor picks the enabled rules about logs of each system.
func logRulesFor(list []store.DetectionRule) map[string][]proto.LogRule {
	out := map[string][]proto.LogRule{}
	for _, r := range list {
		if !r.Enabled || r.Kind != store.RuleKindSigma {
			continue
		}
		rules, _ := sigma.Parse(r.Source)
		for _, os := range logRuleSystems {
			if slices.ContainsFunc(rules, func(sr *sigma.Rule) bool {
				return slices.ContainsFunc(sr.Parts(), func(p *sigma.Rule) bool { return p.Kind == sigma.KindLog && p.OnProduct(os) })
			}) {
				out[os] = append(out[os], proto.LogRule{Name: r.Name, Source: r.Source})
			}
		}
	}
	return out
}

// logFollowConfig packs the rules. No rules have no revision, which is what
// an agent that was never sent any reports.
func logFollowConfig(rules []proto.LogRule) (proto.LogFollowConfig, error) {
	if len(rules) == 0 {
		return proto.LogFollowConfig{}, nil
	}
	rules = slices.Clone(rules)
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	raw, err := json.Marshal(rules)
	if err != nil {
		return proto.LogFollowConfig{}, err
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(raw); err != nil {
		return proto.LogFollowConfig{}, err
	}
	if err := z.Close(); err != nil {
		return proto.LogFollowConfig{}, err
	}
	if b.Len() > maxLogFollowMessage {
		return proto.LogFollowConfig{}, errors.New("there are more rules about event logs than fit in one message; disable some")
	}
	sum := sha256.Sum256(raw)
	return proto.LogFollowConfig{Revision: hex.EncodeToString(sum[:])[:12], Rules: b.Bytes()}, nil
}

func (s *Server) logFollowConfigs(ctx context.Context) (map[string]proto.LogFollowConfig, error) {
	list, err := s.store.ListDetectionRules(ctx, store.RuleKindSigma)
	if err != nil {
		return nil, err
	}
	rules := logRulesFor(list)
	out := map[string]proto.LogFollowConfig{}
	for _, os := range logRuleSystems {
		if out[os], err = logFollowConfig(rules[os]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Server) logFollowLoop(ctx context.Context) {
	ticker := time.NewTicker(logFollowEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.detect.rulesChanged():
		case <-ticker.C:
		}
		s.pushLogRules(ctx)
	}
}

// pushLogRules sends the rules to every online endpoint that runs others.
func (s *Server) pushLogRules(ctx context.Context) {
	configs, err := s.logFollowConfigs(ctx)
	if err != nil {
		s.logger.Warn("event-log rules not sent", "error", err)
		return
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		s.logger.Warn("event-log rules not sent", "error", err)
		return
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	pushed, failed := 0, 0
	for _, a := range agents {
		c, ok := configs[a.OS]
		if !ok || !a.Online || a.LogFollow == nil || a.LogFollow.Revision == c.Revision {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res, err := s.sendAgentCommand(ctx, a.AgentID, proto.AgentCommand{Cmd: "follow_logs", LogFollow: &c})
			if err == nil && !res.OK {
				err = errors.New(res.Error)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				s.logger.Debug("event-log rules not taken", "agent_id", a.AgentID, "error", err)
				return
			}
			pushed++
		}()
	}
	wg.Wait()
	if pushed > 0 || failed > 0 {
		s.logger.Info("event-log rules sent", "endpoints", pushed, "failed", failed)
	}
}

// logRulesStatus is how far the rules about event logs have got.
type logRulesStatus struct {
	// Rules is how many enabled rules are about event logs.
	Rules int `json:"rules"`
	// Following is how many endpoints run the current rules, of those with a
	// system the rules are for.
	Following int `json:"following"`
	// Pending are offline, or have not answered yet.
	Pending int `json:"pending"`
	// TooOld is how many need agent 1.14.0.
	TooOld int `json:"too_old"`
	// Error is why no endpoint can be sent the rules.
	Error string `json:"error,omitempty"`
	// Problems are logs and rules that endpoints cannot follow.
	Problems []logRuleProblem `json:"problems"`
}

type logRuleProblem struct {
	// About is the log or the rule.
	About   string `json:"about"`
	Problem string `json:"problem"`
	// Endpoints is how many report it, Hostnames the first of them.
	Endpoints int      `json:"endpoints"`
	Hostnames []string `json:"hostnames"`
}

func (s *Server) logRulesStatus(ctx context.Context, list []store.DetectionRule) logRulesStatus {
	out := logRulesStatus{Problems: []logRuleProblem{}}
	rules := logRulesFor(list)
	for _, of := range rules {
		out.Rules += len(of)
	}
	if out.Rules == 0 {
		return out
	}
	revisions := map[string]string{}
	for os, of := range rules {
		c, err := logFollowConfig(of)
		if err != nil {
			out.Error = err.Error()
			return out
		}
		revisions[os] = c.Revision
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		out.Error = fmt.Sprintf("list endpoints: %v", err)
		return out
	}
	problems := map[[2]string]*logRuleProblem{}
	for _, a := range agents {
		want, ok := revisions[a.OS]
		switch {
		case !ok || !a.Managed:
			continue
		case a.LogFollow == nil:
			out.TooOld++
			continue
		case a.LogFollow.Revision != want:
			out.Pending++
			continue
		}
		out.Following++
		for about, problem := range a.LogFollow.Problems {
			p := problems[[2]string{about, problem}]
			if p == nil {
				p = &logRuleProblem{About: about, Problem: problem}
				problems[[2]string{about, problem}] = p
			}
			if p.Endpoints++; len(p.Hostnames) < 5 {
				p.Hostnames = append(p.Hostnames, a.Hostname)
			}
		}
	}
	for _, p := range problems {
		out.Problems = append(out.Problems, *p)
	}
	slices.SortFunc(out.Problems, func(a, b logRuleProblem) int {
		if a.Endpoints != b.Endpoints {
			return b.Endpoints - a.Endpoints
		}
		if a.About != b.About {
			return map[bool]int{true: -1, false: 1}[a.About < b.About]
		}
		return map[bool]int{true: -1, false: 1}[a.Problem < b.Problem]
	})
	out.Problems = out.Problems[:min(len(out.Problems), 100)]
	return out
}
