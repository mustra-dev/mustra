package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/sigma"
	"github.com/mustra-dev/mustra/internal/store"
	"github.com/mustra-dev/mustra/internal/yara"
)

// HTTP for detection rules. Reading rules and findings is open like every
// other report; importing, editing, testing, scanning and acknowledging
// take settings.manage, the permission indicators and signals use.

// maxRuleBody keeps a request under the action gate's 4 MiB body limit.
const maxRuleBody = 3 << 20

// yaraLimitsInfo states the agent's scan limits, so the console can say
// them rather than leave them to be discovered.
type yaraLimitsInfo struct {
	// MaxFileBytes is the default largest file scanned; larger files are
	// skipped and counted.
	MaxFileBytes int64 `json:"max_file_bytes"`
	// MaxFileBytesCap is the most a scan may ask for.
	MaxFileBytesCap int64 `json:"max_file_bytes_cap"`
	// MaxFiles is how many files one scan visits at most.
	MaxFiles int `json:"max_files"`
	// TimeBudgetSeconds is how long one scan runs at most, by default.
	TimeBudgetSeconds int `json:"time_budget_seconds"`
	// TimeBudgetCapSeconds is the most a scan may ask for.
	TimeBudgetCapSeconds int `json:"time_budget_cap_seconds"`
	// MaxMatchesPerString is how many matches of one string are counted.
	MaxMatchesPerString int `json:"max_matches_per_string"`
}

var yaraLimits = yaraLimitsInfo{MaxFileBytes: 16 << 20, MaxFileBytesCap: 64 << 20, MaxFiles: 20000,
	TimeBudgetSeconds: yaraManualBudget, TimeBudgetCapSeconds: 1800, MaxMatchesPerString: yara.MaxMatchesPerString}

// listDetectionRulesResponse is what GET /api/hunt/rules answers.
type listDetectionRulesResponse struct {
	Rules []store.DetectionRule `json:"rules"`
	// SigmaCategories is the documented mapping of Sigma logsource
	// categories and field names onto mustra's events.
	SigmaCategories []sigma.CategoryDoc `json:"sigma_categories"`
	// SigmaServices are the event logs that Sigma rules can be about, by
	// logsource service or category. Their events keep the field names of
	// the log.
	SigmaServices []sigma.ServiceDoc `json:"sigma_services"`
	// LogRules says how far the rules about event logs have got.
	LogRules   logRulesStatus `json:"log_rules"`
	YaraLimits yaraLimitsInfo `json:"yara_limits"`
}

func (s *Server) handleListDetectionRules(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if kind != "" && kind != store.RuleKindYARA && kind != store.RuleKindSigma {
		http.Error(w, "kind must be yara or sigma", http.StatusBadRequest)
		return
	}
	list, err := s.store.ListDetectionRules(r.Context(), kind)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listDetectionRulesResponse{Rules: list, SigmaCategories: sigma.Categories,
		SigmaServices: sigma.Services, LogRules: s.logRulesStatus(r.Context(), list), YaraLimits: yaraLimits})
}

// validateRulesRequest is the body of POST /api/hunt/rules/validate.
type validateRulesRequest struct {
	// Kind is yara or sigma; left out, it is guessed from the text.
	Kind string `json:"kind"`
	// Text is one or more rules: a YARA file, or Sigma documents separated
	// by ---.
	Text string `json:"text" api:"required"`
}

// ruleSummary is one rule that compiled.
type ruleSummary struct {
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Severity string   `json:"severity,omitempty"`
	Tags     []string `json:"tags"`
	// Logsource and Fields are the Sigma category and fields it reads.
	Logsource string   `json:"logsource,omitempty"`
	Fields    []string `json:"fields,omitempty"`
	// Counts says, for a Sigma rule about more than one event, what it
	// takes.
	Counts string `json:"counts,omitempty"`
	// Exists is true when importing would replace a rule of that name.
	Exists bool `json:"exists"`
}

// validateRulesResponse is what POST /api/hunt/rules/validate answers.
type validateRulesResponse struct {
	Kind   string        `json:"kind"`
	Rules  []ruleSummary `json:"rules"`
	Errors []ruleError   `json:"errors"`
	// Notes are remarks that do not stop an import, such as a private
	// YARA rule that nothing uses.
	Notes []string `json:"notes"`
}

func validKind(kind string) bool {
	return kind == "" || kind == store.RuleKindYARA || kind == store.RuleKindSigma
}

func (s *Server) summarise(ctx context.Context, rules []parsedRule) []ruleSummary {
	existing := map[string]bool{}
	if list, err := s.store.ListDetectionRules(ctx, ""); err == nil {
		for _, r := range list {
			existing[r.Kind+"\x00"+r.Name] = true
		}
	}
	out := make([]ruleSummary, 0, len(rules))
	for _, p := range rules {
		out = append(out, ruleSummary{Kind: p.Kind, Name: p.Name, Severity: p.Severity, Tags: p.Tags,
			Logsource: p.Logsource, Fields: p.Fields, Counts: p.Counts, Exists: existing[p.Kind+"\x00"+p.Name]})
	}
	return out
}

func (s *Server) handleValidateRules(w http.ResponseWriter, r *http.Request) {
	var req validateRulesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleBody)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		http.Error(w, "text is required", http.StatusBadRequest)
		return
	}
	if !validKind(req.Kind) {
		http.Error(w, "kind must be yara or sigma", http.StatusBadRequest)
		return
	}
	p := parseDetectionRules(req.Kind, req.Text)
	writeJSONResponse(w, validateRulesResponse{Kind: p.kind, Rules: s.summarise(r.Context(), p.rules), Errors: p.errs, Notes: p.notes})
}

// importRulesRequest is the body of POST /api/hunt/rules/import.
type importRulesRequest struct {
	// Kind is yara or sigma; left out, it is guessed from the text.
	Kind string `json:"kind"`
	// Text is one or more rules (a pasted or uploaded file).
	Text string `json:"text" api:"required"`
	// Severity applies to rules that do not state one (YARA meta
	// "severity", Sigma "level"); default warning.
	Severity string `json:"severity"`
	// Enabled is true when left out.
	Enabled *bool `json:"enabled"`
	// ScanOnChange, for YARA rules: scan files integrity monitoring
	// reports written. Default false.
	ScanOnChange bool `json:"scan_on_change"`
	// SkipInvalid imports the rules that compiled and reports the rest.
	// Left out, one refused rule means nothing is imported.
	SkipInvalid bool `json:"skip_invalid"`
}

// importRulesResponse is what POST /api/hunt/rules/import answers, also
// with status 400 when nothing was imported because a rule was refused.
type importRulesResponse struct {
	Kind    string                `json:"kind"`
	Created []store.DetectionRule `json:"created"`
	Updated []store.DetectionRule `json:"updated"`
	Errors  []ruleError           `json:"errors"`
	// Notes are remarks that did not stop the import.
	Notes []string `json:"notes"`
}

func (s *Server) handleImportRules(w http.ResponseWriter, r *http.Request) {
	var req importRulesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleBody)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		http.Error(w, "text is required", http.StatusBadRequest)
		return
	}
	if !validKind(req.Kind) {
		http.Error(w, "kind must be yara or sigma", http.StatusBadRequest)
		return
	}
	parsed := parseDetectionRules(req.Kind, req.Text)
	kind, rules, errs := parsed.kind, parsed.rules, parsed.errs
	resp := importRulesResponse{Kind: kind, Created: []store.DetectionRule{}, Updated: []store.DetectionRule{}, Errors: errs, Notes: parsed.notes}
	if (len(errs) > 0 && !req.SkipInvalid) || len(rules) == 0 {
		writeJSONStatus(w, http.StatusBadRequest, resp)
		return
	}
	fallback := severityFrom(req.Severity, "warning")
	enabled := req.Enabled == nil || *req.Enabled
	who := auth.CurrentUser(r.Context()).Username
	names := []string{}
	for _, p := range rules {
		rule := store.DetectionRule{ID: idgen.New("rule-"), Kind: kind, Name: p.Name, Source: p.Source,
			Severity: firstNonEmptyString(p.Severity, fallback), Tags: p.Tags, Description: p.Description,
			Logsource: p.Logsource, Enabled: enabled, ScanOnChange: req.ScanOnChange && kind == store.RuleKindYARA, CreatedBy: who}
		saved, created, err := s.store.SaveDetectionRule(r.Context(), rule)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if created {
			resp.Created = append(resp.Created, *saved)
		} else {
			resp.Updated = append(resp.Updated, *saved)
		}
		names = append(names, p.Name)
	}
	s.loadDetectionRules(r.Context(), true)
	s.audit(r.Context(), auditEvent{Action: "hunt.rules.import", Actor: who, Target: kind + " rules", Severity: "notice",
		Detail: map[string]any{"rules": names, "created": len(resp.Created), "updated": len(resp.Updated),
			"refused": len(resp.Errors), "scan_on_change": req.ScanOnChange}})
	writeJSONResponse(w, resp)
}

// updateRuleRequest is the body of PUT /api/hunt/rules/{id}. A field
// left out stays as it is, and an empty value clears it.
type updateRuleRequest struct {
	// Source holds the rule, together with the rules it depends on and
	// nothing else. Of several, the rule is the one with its present name,
	// or else the last. Renaming the rule in its source renames the rule.
	Source       string   `json:"source" api:"required"`
	Severity     string   `json:"severity"`
	Tags         []string `json:"tags"`
	Description  string   `json:"description"`
	Enabled      bool     `json:"enabled"`
	ScanOnChange bool     `json:"scan_on_change"`
}

// updateRuleErrorResponse is what PUT /api/hunt/rules/{id} answers with
// status 400 when the source does not compile.
type updateRuleErrorResponse struct {
	Errors []ruleError `json:"errors"`
}

func (s *Server) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	var req updateRuleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleBody)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Source) == "" {
		http.Error(w, "source is required", http.StatusBadRequest)
		return
	}
	cur, err := s.store.GetDetectionRule(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if cur == nil {
		http.Error(w, "no such rule", http.StatusNotFound)
		return
	}
	p, errs := parseOneRule(cur.Kind, cur.Name, req.Source)
	if len(errs) > 0 {
		writeJSONStatus(w, http.StatusBadRequest, updateRuleErrorResponse{Errors: errs})
		return
	}
	next := *cur
	next.Name, next.Source, next.Logsource = p.Name, p.Source, p.Logsource
	next.Severity = severityFrom(req.Severity, firstNonEmptyString(p.Severity, "warning"))
	next.Tags, next.Description, next.Enabled = req.Tags, req.Description, req.Enabled
	next.ScanOnChange = req.ScanOnChange && cur.Kind == store.RuleKindYARA
	out, err := s.store.UpdateDetectionRule(r.Context(), next)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			http.Error(w, "another "+cur.Kind+" rule is already called "+p.Name, http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if out == nil {
		http.Error(w, "no such rule", http.StatusNotFound)
		return
	}
	s.loadDetectionRules(r.Context(), true)
	s.audit(r.Context(), auditEvent{Action: "hunt.rules.save", Actor: auth.CurrentUser(r.Context()).Username, Target: out.Name,
		Severity: "notice", Detail: map[string]any{"kind": out.Kind, "enabled": out.Enabled, "severity": out.Severity, "scan_on_change": out.ScanOnChange}})
	writeJSONResponse(w, out)
}

// parseOneRule compiles the source of the one rule called name. The rules
// it depends on may be there too, since that is how it is stored.
func parseOneRule(kind, name, source string) (parsedRule, []ruleError) {
	parsed := parseDetectionRules(kind, source)
	if len(parsed.errs) > 0 {
		return parsedRule{}, parsed.errs
	}
	p := parsed.rules[len(parsed.rules)-1]
	for _, r := range parsed.rules {
		if r.Name == name {
			p = r
		}
	}
	// What p does not use is not in p's own source.
	if own := parseDetectionRules(kind, p.Source); len(own.rules) != len(parsed.rules) || len(parsed.notes) > 0 {
		return parsedRule{}, []ruleError{{Kind: kind, Line: 1, Column: 1,
			Message: "the source must hold one rule and the rules it uses, nothing else; import a file of several rules instead"}}
	}
	return p, nil
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	cur, err := s.store.GetDetectionRule(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if cur == nil {
		http.Error(w, "no such rule", http.StatusNotFound)
		return
	}
	if err := s.store.DeleteDetectionRule(r.Context(), cur.ID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.loadDetectionRules(r.Context(), true)
	s.audit(r.Context(), auditEvent{Action: "hunt.rules.delete", Actor: auth.CurrentUser(r.Context()).Username, Target: cur.Name,
		Severity: "notice", Detail: map[string]any{"kind": cur.Kind}})
	w.WriteHeader(http.StatusNoContent)
}

// testRulesRequest is the body of POST /api/hunt/rules/test. A YARA rule
// is run against SampleText or SampleBase64 (a file's bytes); a Sigma
// rule against Event and, with Recent, the latest events of its
// logsource. Nothing is recorded.
type testRulesRequest struct {
	Kind string `json:"kind"`
	// Text is the rule source, one or more rules.
	Text string `json:"text" api:"required"`
	// SampleText is data to scan with YARA rules.
	SampleText string `json:"sample_text"`
	// SampleBase64 is binary data to scan with YARA rules (at most 4 MiB
	// decoded); used instead of SampleText when given.
	SampleBase64 string `json:"sample_base64"`
	// Event is one event for Sigma rules, keyed by Sigma field names
	// (Image, CommandLine, ...). Its kind is taken from the rule.
	Event map[string]string `json:"event"`
	// Recent runs Sigma rules over the last 1000 stored events of their
	// logsource.
	Recent bool `json:"recent"`
}

// yaraTestMatch is one YARA rule matching the sample.
type yaraTestMatch struct {
	Rule    string                `json:"rule"`
	Tags    []string              `json:"tags"`
	Strings []proto.YaraStringHit `json:"strings"`
}

// yaraTestUndecided is a YARA rule that could not be decided on the sample.
type yaraTestUndecided struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// yaraTestBudget is how long rules may work on a sample: this runs in the
// server, while somebody waits.
const yaraTestBudget = 15 * time.Second

// sigmaTestHit is one stored event a Sigma rule would have matched.
type sigmaTestHit struct {
	Rule     string    `json:"rule"`
	Hostname string    `json:"hostname"`
	AgentID  string    `json:"agent_id"`
	At       time.Time `json:"at"`
	Summary  string    `json:"summary"`
}

// testRulesResponse is what POST /api/hunt/rules/test answers.
type testRulesResponse struct {
	Kind   string      `json:"kind"`
	Errors []ruleError `json:"errors"`
	// Rules is how many rules compiled and were tried.
	Rules int `json:"rules"`
	// Yara lists the YARA rules that matched the sample.
	Yara []yaraTestMatch `json:"yara"`
	// YaraNotEvaluated lists the rules that could not be decided, which
	// says nothing about whether they match.
	YaraNotEvaluated []yaraTestUndecided `json:"yara_not_evaluated"`
	// SampleBytes is the size of the scanned sample.
	SampleBytes int `json:"sample_bytes"`
	// SigmaEventMatches names the Sigma rules that matched Event.
	SigmaEventMatches []string `json:"sigma_event_matches"`
	// SigmaEventCounted names the rules about a number of events that would
	// count Event as one.
	SigmaEventCounted []string `json:"sigma_event_counted"`
	// Scanned is how many stored events Recent evaluated.
	Scanned int            `json:"scanned"`
	Hits    []sigmaTestHit `json:"hits"`
}

func (s *Server) handleTestRules(w http.ResponseWriter, r *http.Request) {
	var req testRulesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleBody)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		http.Error(w, "text is required", http.StatusBadRequest)
		return
	}
	if !validKind(req.Kind) {
		http.Error(w, "kind must be yara or sigma", http.StatusBadRequest)
		return
	}
	parsed := parseDetectionRules(req.Kind, req.Text)
	resp := testRulesResponse{Kind: parsed.kind, Errors: parsed.errs, Yara: []yaraTestMatch{}, YaraNotEvaluated: []yaraTestUndecided{}, SigmaEventMatches: []string{}, SigmaEventCounted: []string{}, Hits: []sigmaTestHit{}}
	switch parsed.kind {
	case store.RuleKindYARA:
		rs, _ := yara.Parse(req.Text)
		resp.Rules = len(rs.Rules)
		data := []byte(req.SampleText)
		if req.SampleBase64 != "" {
			b, err := base64.StdEncoding.DecodeString(req.SampleBase64)
			if err != nil {
				http.Error(w, "sample_base64 is not valid base64", http.StatusBadRequest)
				return
			}
			data = b
		}
		if len(data) > 4<<20 {
			http.Error(w, "the sample is larger than 4 MiB; scan the file on an endpoint instead", http.StatusRequestEntityTooLarge)
			return
		}
		resp.SampleBytes = len(data)
		deadline := time.Now().Add(yaraTestBudget)
		res := rs.Scan(data, yara.ScanOptions{MaxStrings: 20, MaxData: 64, Stop: func() bool {
			return r.Context().Err() != nil || time.Now().After(deadline)
		}})
		for _, n := range res.NotEvaluated {
			resp.YaraNotEvaluated = append(resp.YaraNotEvaluated, yaraTestUndecided{Rule: n.Rule, Reason: n.Reason})
		}
		for _, m := range res.Matches {
			tm := yaraTestMatch{Rule: m.Rule, Tags: m.Tags, Strings: []proto.YaraStringHit{}}
			if tm.Tags == nil {
				tm.Tags = []string{}
			}
			for _, st := range m.Strings {
				tm.Strings = append(tm.Strings, proto.YaraStringHit{ID: st.ID, Offset: st.Offset, Length: st.Length, Data: yara.Printable(st.Data)})
			}
			resp.Yara = append(resp.Yara, tm)
		}
	case store.RuleKindSigma:
		rules, _ := sigma.Parse(req.Text)
		resp.Rules = len(rules)
		if len(req.Event) > 0 {
			for _, sr := range rules {
				matched := slices.ContainsFunc(sr.Parts(), func(p *sigma.Rule) bool {
					if p.Kind == sigma.KindLog {
						return p.Match(p.Sample(req.Event))
					}
					return p.Match(sigma.Event{Kind: p.Kind, Op: firstOp(p), Fields: req.Event})
				})
				switch {
				case matched && sr.Count != nil:
					resp.SigmaEventCounted = append(resp.SigmaEventCounted, sr.Title)
				case matched:
					resp.SigmaEventMatches = append(resp.SigmaEventMatches, sr.Title)
				}
			}
		}
		if req.Recent {
			resp.Scanned, resp.Hits = s.sigmaRecent(r.Context(), rules)
		}
	}
	writeJSONResponse(w, resp)
}

// sigmaTestHits is how many hits a test shows.
const sigmaTestHits = 200

// firstOp lets a sample event pass a category's operation filter: a
// pasted event has no operation of its own.
func firstOp(r *sigma.Rule) string {
	switch r.Logsource.Category {
	case "file_event", "file_change":
		return "write"
	case "file_delete":
		return "remove"
	case "file_rename":
		return "rename"
	case "registry_add":
		return "create"
	case "registry_delete":
		return "delete"
	case "registry_set", "registry_event":
		return "set"
	}
	return ""
}

// sigmaRecent runs rules over the latest stored events, in the order they
// happened. Rules about a number of events count from nothing, apart from
// the live counts.
func (s *Server) sigmaRecent(ctx context.Context, rules []*sigma.Rule) (int, []sigmaTestHit) {
	kinds := map[string]bool{}
	counter, counting := sigma.NewCounter(), map[string]*sigma.Rule{}
	for i, r := range rules {
		counting[strconv.Itoa(i)] = r
		for _, k := range r.Kinds() {
			kinds[k] = true
		}
	}
	counter.SetRules(counting)
	type stored struct {
		ev            sigma.Event
		agentID, host string
		at            time.Time
		summary       string
		count         int
	}
	var events []stored
	hits := []sigmaTestHit{}
	osCache := map[string]string{}
	osOf := func(id string) string {
		if v, ok := osCache[id]; ok {
			return v
		}
		v := s.agentOS(ctx, id)
		osCache[id] = v
		return v
	}
	add := func(ev sigma.Event, agentID, host string, at time.Time, summary string, count int) {
		ev.OS = osOf(agentID)
		events = append(events, stored{ev, agentID, host, at, summary, count})
	}
	for kind := range kinds {
		switch kind {
		case "process":
			evs, _ := s.store.ListProcessEvents(ctx, "", "", false, 1000)
			for _, e := range evs {
				if e.Kind != "start" {
					continue
				}
				pe := proto.ProcessEvent{PID: e.PID, PPID: e.PPID, Name: e.Name, Cmdline: e.Cmdline, Username: e.Username,
					Exe: e.Exe, Cwd: e.Cwd, ParentName: e.ParentName, ParentExe: e.ParentExe, ParentCmdline: e.ParentCmdline}
				add(processSigmaEvent(pe), e.AgentID, e.Hostname, e.At, strings.TrimSpace(e.Name+" "+e.Cmdline), e.Count)
			}
		case "file":
			evs, _ := s.store.ListFileEvents(ctx, "", false, 1000)
			for _, e := range evs {
				add(fileSigmaEvent(proto.FileEvent{Path: e.Path, Op: e.Op}), e.AgentID, e.Hostname, e.At, e.Op+" "+e.Path, 1)
			}
		default:
			evs, _ := s.store.ListRecorderEvents(ctx, kind, "", "", false, 1000)
			for _, e := range evs {
				if e.Kind == sigma.KindLog {
					add(sigma.Event{Kind: e.Kind, Op: e.Op, Fields: e.Fields}, e.AgentID, e.Hostname, e.At, e.Summary, e.Count)
				} else if ev, ok := recorderSigmaEvent(e.Kind, e.Fields); ok {
					add(ev, e.AgentID, e.Hostname, e.At, e.Summary, e.Count)
				}
			}
		}
	}
	slices.SortStableFunc(events, func(a, b stored) int { return a.at.Compare(b.at) })
	for _, e := range events {
		for i, r := range rules {
			if !r.Match(e.ev) {
				continue
			}
			summary := e.summary
			if r.Count != nil {
				hit := counter.Add(strconv.Itoa(i), e.agentID, e.ev, e.at, e.count)
				if hit == nil {
					continue
				}
				summary = countSummary(r.Count, hit, summary)
			}
			// Only the latest are shown.
			if len(hits) >= 2*sigmaTestHits {
				hits = append(hits[:0], hits[sigmaTestHits:]...)
			}
			hits = append(hits, sigmaTestHit{Rule: r.Title, Hostname: e.host, AgentID: e.agentID, At: e.at, Summary: summary})
		}
	}
	slices.Reverse(hits)
	return len(events), hits[:min(len(hits), sigmaTestHits)]
}

// --- YARA scans --------------------------------------------------------------

// yaraScanRequest is the body of POST /api/hunt/rules/scan.
type yaraScanRequest struct {
	// AgentIDs are the endpoints to scan. Left out (with GroupIDs left
	// out too), every endpoint in reach.
	AgentIDs []string `json:"agent_ids"`
	// GroupIDs, instead of AgentIDs, scans the groups' members.
	GroupIDs []string `json:"group_ids"`
	// Paths are files, directories (walked recursively) or glob patterns,
	// as the endpoint names them.
	Paths []string `json:"paths" api:"required"`
	// RuleIDs are the YARA rules to run; left out, every enabled one.
	RuleIDs []string `json:"rule_ids"`
	// Exclude names directories never entered: a bare name at any depth,
	// or a path prefix.
	Exclude           []string `json:"exclude"`
	MaxFileBytes      int64    `json:"max_file_bytes"`
	TimeBudgetSeconds int      `json:"time_budget_seconds"`
}

// yaraScanResponse is what POST /api/hunt/rules/scan answers.
type yaraScanResponse struct {
	Dispatched int              `json:"dispatched"`
	Failed     int              `json:"failed"`
	Scans      []store.YaraScan `json:"scans"`
}

var errNoScanPaths = httpError{http.StatusBadRequest, "name at least one path, directory or glob to scan"}

// yaraScanPaths checks the paths of a scan started by hand or on a schedule.
func yaraScanPaths(in []string) ([]string, error) {
	paths := []string{}
	for _, p := range in {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if err := proto.CheckEvidencePattern(p, proto.IsWindowsPath(p)); err != nil {
			return nil, httpError{http.StatusBadRequest, err.Error()}
		}
		paths = append(paths, p)
	}
	if len(paths) == 0 {
		return nil, errNoScanPaths
	}
	if len(paths) > 100 {
		return nil, httpError{http.StatusBadRequest, "at most 100 paths per scan"}
	}
	return paths, nil
}

func (s *Server) handleYaraScan(w http.ResponseWriter, r *http.Request) {
	var req yaraScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if len(req.Paths) == 0 {
		http.Error(w, errNoScanPaths.Error(), http.StatusBadRequest)
		return
	}
	paths, err := yaraScanPaths(req.Paths)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	specs, err := s.yaraSpecs(r.Context(), req.RuleIDs, false)
	if err != nil {
		var he httpError
		if asHTTPError(err, &he) {
			http.Error(w, he.msg, he.code)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(specs) == 0 {
		http.Error(w, "there are no enabled YARA rules to scan with; import one first", http.StatusBadRequest)
		return
	}
	targets := req.AgentIDs
	if len(targets) == 0 {
		if len(req.GroupIDs) > 0 {
			targets, err = s.groupMembers(r.Context(), req.GroupIDs)
		} else {
			targets, err = s.allAgentIDs(r.Context())
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// A fleet or group scan goes to the endpoints that can answer;
		// named endpoints are tried even when they look offline.
		targets = s.onlineOnly(r.Context(), targets)
	}
	if len(targets) == 0 {
		http.Error(w, "no endpoints to scan", http.StatusBadRequest)
		return
	}
	budget := req.TimeBudgetSeconds
	if budget <= 0 {
		budget = yaraManualBudget
	}
	who := auth.CurrentUser(r.Context()).Username
	names := make([]string, 0, len(specs))
	for _, sp := range specs {
		names = append(names, sp.Name)
	}
	// Recorded before anything is sent: what was asked for is worth
	// having even if no endpoint answers.
	s.audit(r.Context(), auditEvent{Action: "hunt.yara.scan", Actor: who, Target: strconv.Itoa(len(targets)) + " endpoint(s)",
		Severity: "notice", Detail: map[string]any{"agent_ids": targets, "paths": paths, "rules": names}})
	writeJSONResponse(w, s.fanOutYaraScan(context.WithoutCancel(r.Context()), targets, who, "", proto.YaraScanJob{
		Rules: specs, Paths: paths, Exclude: req.Exclude, MaxFileBytes: req.MaxFileBytes, TimeBudgetSeconds: budget, Origin: "manual"}))
}

// fanOutYaraScan sends the same scan to every target, a few at a time, and
// waits for each endpoint's immediate answer.
func (s *Server) fanOutYaraScan(ctx context.Context, targets []string, who, scheduleID string, job proto.YaraScanJob) yaraScanResponse {
	resp := yaraScanResponse{Scans: make([]store.YaraScan, 0, len(targets))}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, id := range targets {
		job.ScanID = idgen.New("yscan-")
		wg.Add(1)
		go func(id string, job proto.YaraScanJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sc := s.dispatchYaraScan(ctx, id, who, scheduleID, "", job)
			sc.Hostname = s.hostnameFor(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if sc.Status == "failed" {
				resp.Failed++
			} else {
				resp.Dispatched++
			}
			resp.Scans = append(resp.Scans, sc)
		}(id, job)
	}
	wg.Wait()
	sort.Slice(resp.Scans, func(i, j int) bool { return resp.Scans[i].Hostname < resp.Scans[j].Hostname })
	return resp
}

// listYaraScansResponse is what GET /api/hunt/rule-scans answers.
type listYaraScansResponse struct {
	Scans []store.YaraScan `json:"scans"`
	// Total counts every scan recorded; scans lists the newest.
	Total int `json:"total"`
}

func (s *Server) handleListYaraScans(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.store.ListYaraScans(r.Context(), limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	total, err := s.store.CountYaraScans(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listYaraScansResponse{Scans: list, Total: total})
}

// cancelYaraScanResponse is what POST /api/hunt/rule-scans/{id}/cancel
// answers: the endpoint's reply.
type cancelYaraScanResponse struct {
	Output string `json:"output"`
}

func (s *Server) handleCancelYaraScan(w http.ResponseWriter, r *http.Request) {
	sc, err := s.store.GetYaraScan(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if sc == nil {
		http.Error(w, "no such scan", http.StatusNotFound)
		return
	}
	if sc.FinishedAt != nil {
		http.Error(w, "the scan has already ended", http.StatusConflict)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "hunt.yara.cancel", Actor: auth.CurrentUser(r.Context()).Username,
		Target: s.hostnameFor(r.Context(), sc.AgentID), AgentID: sc.AgentID, Severity: "notice", Detail: map[string]any{"scan_id": sc.ID}})
	res, err := s.sendAgentCommand(r.Context(), sc.AgentID, proto.AgentCommand{Cmd: "yara_cancel", ActionID: sc.ID})
	if err != nil {
		http.Error(w, "the endpoint did not answer: "+noReplyReason(err), http.StatusGatewayTimeout)
		return
	}
	if !res.OK {
		http.Error(w, "the endpoint refused: "+res.Error, http.StatusBadGateway)
		return
	}
	if res.Output == proto.YaraNoSuchScan {
		// The agent restarted, or its report is on the way and replaces this.
		if err := s.store.SetYaraScanStatus(r.Context(), sc.ID, "cancelled", "The endpoint did not have this scan any more: its agent may have restarted."); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	writeJSONResponse(w, cancelYaraScanResponse{Output: res.Output})
}

func resolveYaraScanCancel(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	sc, err := s.store.GetYaraScan(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if sc == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such scan"}
	}
	return endpointAction{Explicit: []string{sc.AgentID}, Summary: "cancel YARA scan " + sc.ID}, nil
}

// readsEndpointLogs reports whether text holds a Sigma rule about event logs.
func readsEndpointLogs(text string) bool {
	rules, _ := sigma.Parse(text)
	return slices.ContainsFunc(rules, func(r *sigma.Rule) bool { return slices.Contains(r.Kinds(), sigma.KindLog) })
}

// resolveRuleSave: a YARA rule that scans on change runs unattended on
// every endpoint that reports a file event, and a Sigma rule about event logs
// has every endpoint send what it matches there, so saving one is checked
// against the whole fleet; any other rule reaches no endpoint.
func resolveRuleSave(s *Server, _ *http.Request, body []byte) (endpointAction, error) {
	var b struct {
		ScanOnChange bool   `json:"scan_on_change"`
		Text         string `json:"text"`   // of an import
		Source       string `json:"source"` // of an update
	}
	_ = json.Unmarshal(body, &b)
	if readsEndpointLogs(b.Text + "\n---\n" + b.Source) {
		return endpointAction{Fleet: s.allAgentIDs, Summary: "Sigma rule reading endpoints' event logs"}, nil
	}
	if !b.ScanOnChange {
		return endpointAction{}, nil
	}
	return endpointAction{Fleet: s.allAgentIDs, Summary: "YARA rule scanning on file change"}, nil
}

// --- findings ------------------------------------------------------------------

// listRuleFindingsResponse is what GET /api/hunt/rule-findings answers.
type listRuleFindingsResponse struct {
	Findings []store.RuleFinding `json:"findings"`
	// Outstanding counts every finding not acknowledged, listed or not; of
	// one rule when rule_id is given.
	Outstanding int `json:"outstanding"`
	// Total counts every finding recorded, listed or not; of one rule when
	// rule_id is given.
	Total int `json:"total"`
}

func (s *Server) handleListRuleFindings(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	ruleID := r.URL.Query().Get("rule_id")
	list, err := s.store.ListRuleFindings(r.Context(), ruleID, limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	n, err := s.store.CountRuleFindings(r.Context(), ruleID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listRuleFindingsResponse{Findings: list, Outstanding: n.Outstanding, Total: n.Total})
}

// ackRuleFindingRequest is the body of POST /api/hunt/rule-findings/{id}/ack.
type ackRuleFindingRequest struct {
	// Acknowledged is true when left out, or with no body at all. False
	// re-opens the finding.
	Acknowledged *bool `json:"acknowledged"`
}

func (s *Server) handleAckRuleFinding(w http.ResponseWriter, r *http.Request) {
	var req ackRuleFindingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	ack := req.Acknowledged == nil || *req.Acknowledged
	found, err := s.store.AcknowledgeRuleFinding(r.Context(), r.PathValue("id"), ack)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such finding", http.StatusNotFound)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "hunt.rules.acknowledge", Actor: auth.CurrentUser(r.Context()).Username, Target: r.PathValue("id"),
		Detail: map[string]any{"acknowledged": ack}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) onlineOnly(ctx context.Context, ids []string) []string {
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return ids
	}
	online := map[string]bool{}
	for _, a := range agents {
		online[a.AgentID] = a.Online
	}
	out := ids[:0:0]
	for _, id := range ids {
		if online[id] {
			out = append(out, id)
		}
	}
	return out
}
