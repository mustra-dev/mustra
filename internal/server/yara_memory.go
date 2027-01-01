package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// YARA scans of process memory.
//
// A scan says where a rule matched and never what is there, but the rule is
// chosen by the person asking, so with enough rules they could read a
// secret one guess at a time. It is therefore held to what collecting memory
// as evidence asks for (the threats.collect permission, the evidence action
// group and approvals, a reason in the audit log, endpoints named one by
// one) on top of what running a rule asks for. There is no schedule for it
// and no scan on change.

// yaraMemoryScanRequest is the body of POST /api/hunt/rules/scan-memory.
type yaraMemoryScanRequest struct {
	// AgentIDs are the endpoints to scan, at most 100. They are named one
	// by one: an empty list is refused, never every endpoint.
	AgentIDs []string `json:"agent_ids" api:"required"`
	// Processes are process names to scan, which may contain * and ?,
	// compared without regard to case. Left out, every process.
	Processes []string `json:"processes"`
	// RuleIDs are the YARA rules to run; left out, every enabled one. Rules
	// that use the pe or elf module read files and are not evaluated here.
	RuleIDs           []string `json:"rule_ids"`
	TimeBudgetSeconds int      `json:"time_budget_seconds"`
	// Reason is why memory is being read. It goes into the audit log.
	Reason string `json:"reason" api:"required"`
}

const (
	yaraMemoryMaxEndpoints = 100
	yaraMemoryMaxProcesses = 50
)

func resolveYaraMemoryScan(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	a, err := bodyAgentsRequired("agent_ids")(s, r, body)
	if err != nil {
		return a, err
	}
	var b yaraMemoryScanRequest
	_ = json.Unmarshal(body, &b)
	what := "every process"
	if len(b.Processes) > 0 {
		what = strings.Join(b.Processes, ", ")
	}
	a.Summary = fmt.Sprintf("YARA scan of the memory of %s on %d endpoint(s): %s", safeTruncate(what, 200), len(a.Explicit), safeTruncate(b.Reason, 300))
	return a, nil
}

func (s *Server) handleYaraMemoryScan(w http.ResponseWriter, r *http.Request) {
	var req yaraMemoryScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		http.Error(w, "a reason is required: process memory holds secrets, and the audit log says why it was read", http.StatusBadRequest)
		return
	}
	if len(req.AgentIDs) == 0 {
		http.Error(w, "name the endpoints in agent_ids", http.StatusBadRequest)
		return
	}
	if err := req.check(); err != nil {
		writeHTTPError(w, err)
		return
	}
	specs, err := s.yaraSpecs(r.Context(), req.RuleIDs, false)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	if len(specs) == 0 {
		http.Error(w, "there are no enabled YARA rules to scan with; import one first", http.StatusBadRequest)
		return
	}
	if !slices.ContainsFunc(specs, func(sp proto.YaraRuleSpec) bool { return !yaraInfo(sp.Source).readsFile }) {
		http.Error(w, "every rule chosen uses the pe or elf module, which reads files; process memory has no such headers", http.StatusBadRequest)
		return
	}
	names := make([]string, 0, len(specs))
	for _, sp := range specs {
		names = append(names, sp.Name)
	}
	who := auth.CurrentUser(r.Context()).Username
	// Recorded before anything is sent, as for a scan of files.
	s.audit(r.Context(), auditEvent{Action: "hunt.yara.scan_memory", Actor: who, Target: strconv.Itoa(len(req.AgentIDs)) + " endpoint(s)",
		Severity: "warning", Detail: map[string]any{"agent_ids": req.AgentIDs, "processes": req.Processes, "rules": names, "reason": req.Reason}})
	budget := req.TimeBudgetSeconds
	if budget <= 0 {
		budget = yaraManualBudget
	}
	writeJSONResponse(w, s.fanOutYaraScan(context.WithoutCancel(r.Context()), req.AgentIDs, who, "", proto.YaraScanJob{
		Rules: specs, Memory: &proto.YaraMemoryTarget{Processes: req.Processes}, TimeBudgetSeconds: budget, Origin: "manual"}))
}

// check trims the request and holds it to its bounds.
func (req *yaraMemoryScanRequest) check() error {
	bad := func(msg string) error { return httpError{http.StatusBadRequest, msg} }
	req.Reason = strings.TrimSpace(req.Reason)
	req.AgentIDs, req.Processes = cleanIDs(req.AgentIDs), cleanIDs(req.Processes)
	switch {
	case utf8.RuneCountInString(req.Reason) > 2000:
		return bad("the reason is limited to 2000 characters")
	case len(req.AgentIDs) == 0 || len(req.AgentIDs) > yaraMemoryMaxEndpoints:
		return bad(fmt.Sprintf("name between 1 and %d endpoints", yaraMemoryMaxEndpoints))
	case len(req.Processes) > yaraMemoryMaxProcesses:
		return bad(fmt.Sprintf("name at most %d processes", yaraMemoryMaxProcesses))
	case req.TimeBudgetSeconds < 0 || req.TimeBudgetSeconds > yaraLimits.TimeBudgetCapSeconds:
		return bad(fmt.Sprintf("time_budget_seconds is at most %d", yaraLimits.TimeBudgetCapSeconds))
	}
	for _, p := range req.Processes {
		if _, err := path.Match(p, ""); err != nil || len(p) > 200 || strings.ContainsAny(p, `/\`) {
			return bad(fmt.Sprintf("%q is not a process name; give the name without its folder, with * and ? as wildcards", p))
		}
	}
	return nil
}

// checkYaraMemoryAgent says why an endpoint cannot scan memory, if so.
func checkYaraMemoryAgent(osName string, level int) error {
	switch {
	case osName == "darwin":
		return errors.New("scanning process memory is not supported on macOS: reading another process's memory needs a debugger entitlement the agent does not have")
	case osName != "linux" && osName != "windows":
		return fmt.Errorf("scanning process memory is not supported on %s", firstNonEmptyString(osName, "an endpoint whose system is not known yet"))
	case level < 3:
		return errors.New("scanning process memory needs agent " + yaraLevel3Agent + "; update this one")
	}
	return nil
}

// skippedProcesses and notEvaluatedRules bound what an agent reports before
// it is stored.
func skippedProcesses(in map[string]int) map[string]int {
	out := map[string]int{}
	for why, n := range in {
		if len(out) < 20 && n > 0 {
			out[safeTruncate(why, 200)] = n
		}
	}
	return out
}

func notEvaluatedRules(in []proto.YaraNotEvaluated) []store.YaraNotEvaluated {
	var out []store.YaraNotEvaluated
	for _, n := range in[:min(len(in), 1000)] {
		out = append(out, store.YaraNotEvaluated{RuleID: safeTruncate(n.RuleID, 100), Rule: safeTruncate(n.Rule, 200),
			Reason: safeTruncate(n.Reason, 300), Count: n.Count, Example: safeTruncate(n.Example, 500)})
	}
	return out
}

// recordProcessMatches turns the matches of a memory scan into findings, one
// per rule and run of a process: a restart is a new process, and finding it
// again is news.
func (s *Server) recordProcessMatches(ctx context.Context, rep proto.YaraScanReport, asked map[string]bool) error {
	host := ""
	var failed []error
	for _, m := range rep.ProcessMatches {
		if !asked[m.RuleID] {
			continue
		}
		rule, err := s.store.GetDetectionRule(ctx, m.RuleID)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		if rule == nil {
			continue // deleted since
		}
		hits := make([]map[string]any, 0, len(m.Strings))
		for _, h := range m.Strings[:min(len(m.Strings), 50)] {
			hits = append(hits, map[string]any{"id": safeTruncate(h.ID, 200), "address": safeTruncate(h.Address, 40), "length": h.Length,
				"region": safeTruncate(h.Region, 80), "perms": safeTruncate(h.Perms, 10), "path": safeTruncate(h.Path, 500)})
		}
		name, exe := safeTruncate(m.Name, 300), safeTruncate(m.Exe, 1000)
		value := fmt.Sprintf("process %s#%d@%s", firstNonEmptyString(exe, name), m.PID, safeTruncate(m.StartedAt, 40))
		where := fmt.Sprintf("the memory of %s (pid %d)", name, m.PID)
		detail := map[string]any{"process": name, "pid": m.PID, "exe": exe, "user": safeTruncate(m.Username, 200), "started_at": safeTruncate(m.StartedAt, 40),
			"memory": hits, "partial": m.Partial, "scan_id": rep.ScanID, "origin": rep.Origin}
		isNew, err := s.store.RecordRuleFinding(ctx, store.RuleFinding{ID: idgen.New("rule-f-"), RuleID: rule.ID, AgentID: rep.AgentID,
			MatchedValue: value, Context: where + " matched", Detail: detail})
		if err != nil {
			failed = append(failed, fmt.Errorf("record yara memory finding of %q: %w", rule.Name, err))
			continue
		}
		if !isNew {
			continue
		}
		if host == "" {
			host = s.hostnameFor(ctx, rep.AgentID)
		}
		s.logger.Warn("yara rule matched process memory", "rule", rule.Name, "host", host, "process", name, "pid", m.PID)
		s.notifyDetection(ctx, *rule, rep.AgentID, host, where+" on "+host,
			map[string]any{"process": name, "pid": m.PID, "exe": exe, "scan_id": rep.ScanID})
		s.findingRaised(ctx, detectionFinding{Kind: "yara", RuleID: rule.ID, Name: rule.Name, Severity: rule.Severity,
			AgentID: rep.AgentID, Value: value})
	}
	return errors.Join(failed...)
}
