package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/yara"
)

// The first agents that report AgentSettings.YaraLevel 2, 3 and 4.
const (
	yaraLevel2Agent = "1.10.0"
	yaraLevel3Agent = "1.11.0"
	yaraLevel4Agent = "1.13.0"
)

// yaraRuleInfo is what the server has to know of a rule before sending it.
type yaraRuleInfo struct {
	level     int
	readsFile bool // it uses the pe or elf module
}

// yaraRuleInfos remembers sources already compiled: a scan of the fleet
// asks about every rule once per endpoint. Compiling is the only way to
// know, since the words that would give a rule away are allowed in strings.
var yaraRuleInfos = struct {
	sync.Mutex
	m map[[sha256.Size]byte]yaraRuleInfo
}{m: map[[sha256.Size]byte]yaraRuleInfo{}}

const yaraRuleInfosMax = 20000

func yaraInfo(source string) yaraRuleInfo {
	key := sha256.Sum256([]byte(source))
	yaraRuleInfos.Lock()
	info, ok := yaraRuleInfos.m[key]
	yaraRuleInfos.Unlock()
	if ok {
		return info
	}
	rs, _ := yara.Parse(source)
	info.level = 1
	if rs != nil {
		info.readsFile = rs.ReadsFile()
		for _, r := range rs.Rules {
			info.level = max(info.level, r.Level())
		}
	}
	yaraRuleInfos.Lock()
	defer yaraRuleInfos.Unlock()
	if len(yaraRuleInfos.m) >= yaraRuleInfosMax {
		clear(yaraRuleInfos.m)
	}
	yaraRuleInfos.m[key] = info
	return info
}

// trimYaraJob takes out what an agent of this level cannot do and says so.
// Such an agent refuses a whole scan over one rule it cannot compile, and
// reads ** as *, which searches one level and reports a clean result.
func trimYaraJob(job *proto.YaraScanJob, level int, windows bool) (leftOut string) {
	if level >= yara.Level {
		return ""
	}
	level = max(level, 1)
	var rules []proto.YaraRuleSpec
	names := map[int][]string{}
	for _, r := range job.Rules {
		if need := yaraInfo(r.Source).level; need > level {
			names[need] = append(names[need], r.Name)
			continue
		}
		rules = append(rules, r)
	}
	var paths, deep []string
	for _, p := range job.Paths {
		win := proto.IsWindowsPath(p)
		switch {
		case level >= 2 || !proto.RecursiveEvidencePattern(p, win):
			paths = append(paths, p)
		case win == windows:
			deep = append(deep, p)
		}
		// The rest are the other platform's patterns, which match nothing here.
	}
	var notes []string
	if len(names[2]) > 0 {
		notes = append(notes, "rules using xor or base64: "+strings.Join(names[2], ", "))
	}
	if len(deep) > 0 {
		notes = append(notes, "paths using **: "+strings.Join(deep, ", "))
		job.Paths = paths
	}
	if len(notes) > 0 {
		leftOut = "not scanned, needs agent " + yaraLevel2Agent + ": " + strings.Join(notes, "; ")
	}
	for _, l := range []struct {
		level       int
		agent, what string
	}{
		{3, yaraLevel3Agent, "loops, modules, other rules or newer operators"},
		{4, yaraLevel4Agent, "a program's signatures, rich header or delayed imports, or elf.import_md5"},
	} {
		if len(names[l.level]) == 0 {
			continue
		}
		if leftOut != "" {
			leftOut += ". "
		}
		leftOut += "not scanned, needs agent " + l.agent + ": rules using " + l.what + ": " + strings.Join(names[l.level], ", ")
	}
	if len(names) > 0 {
		job.Rules = rules
	}
	return safeTruncate(leftOut, 2000)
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
	if job.Memory != nil {
		return "", checkYaraMemoryAgent(osName, reported.YaraLevel)
	}
	return trimYaraJob(job, reported.YaraLevel, osName == "windows"), nil
}
