package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/yara"
)

// yaraLevel2Agent is the first agent that reports AgentSettings.YaraLevel 2.
const yaraLevel2Agent = "1.10.0"

// yaraRuleLevel is the engine level a rule source needs. Every use of the
// newer modifiers contains one of these words, so other rules are not
// compiled again.
func yaraRuleLevel(source string) int {
	if !strings.Contains(source, "xor") && !strings.Contains(source, "base64") {
		return 1
	}
	rs, _ := yara.Parse(source)
	level := 1
	if rs != nil {
		for _, r := range rs.Rules {
			level = max(level, r.Level())
		}
	}
	return level
}

// trimYaraJob takes out what an agent of this level cannot do and says so.
// Such an agent refuses a whole scan over one rule it cannot compile, and
// reads ** as *, which searches one level and reports a clean result.
func trimYaraJob(job *proto.YaraScanJob, level int, windows bool) (leftOut string) {
	if level >= 2 {
		return ""
	}
	var rules []proto.YaraRuleSpec
	var names []string
	for _, r := range job.Rules {
		if yaraRuleLevel(r.Source) > max(level, 1) {
			names = append(names, r.Name)
			continue
		}
		rules = append(rules, r)
	}
	var paths, deep []string
	for _, p := range job.Paths {
		win := proto.IsWindowsPath(p)
		switch {
		case !proto.RecursiveEvidencePattern(p, win):
			paths = append(paths, p)
		case win == windows:
			deep = append(deep, p)
		}
		// The rest are the other platform's patterns, which match nothing here.
	}
	var notes []string
	if len(names) > 0 {
		notes = append(notes, "rules using xor or base64: "+strings.Join(names, ", "))
		job.Rules = rules
	}
	if len(deep) > 0 {
		notes = append(notes, "paths using **: "+strings.Join(deep, ", "))
		job.Paths = paths
	}
	if len(notes) == 0 {
		return ""
	}
	return safeTruncate("not scanned, needs agent "+yaraLevel2Agent+": "+strings.Join(notes, "; "), 2000)
}

// fitYaraJob trims a scan to what the endpoint's agent reports it can do.
// An agent that reports nothing predates the levels.
func (s *Server) fitYaraJob(ctx context.Context, agentID string, job *proto.YaraScanJob) (string, error) {
	osName, raw, err := s.store.GetAgentSettings(ctx, agentID)
	if err != nil {
		return "", fmt.Errorf("read what the agent supports: %w", err)
	}
	var reported proto.AgentSettings
	_ = json.Unmarshal(raw, &reported)
	return trimYaraJob(job, reported.YaraLevel, osName == "windows"), nil
}
