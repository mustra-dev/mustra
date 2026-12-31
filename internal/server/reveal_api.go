package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/reveal"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Reveal: sensitive-data discovery.
//
// A rule says what to look for (patterns), where (roots per OS), on which
// endpoints (computer groups) and how often. The server turns it into one
// job per endpoint and sends it as a command; the agent walks the files,
// runs the patterns, confirms matches with validators, and publishes a
// report with masked snippets. The report lands in Reveal's tables through
// the sensor consumer. Nothing about a file but its path, its size, its
// modification time and a masked fragment ever leaves the endpoint.

const revealDispatchConcurrency = 8

// revealTemplates are the rule sets an operator starts from -- the
// compliance regimes commonly shipped as rule sets, expressed as drafts.
func revealTemplates() []store.RevealRule {
	home := map[string][]string{"linux": {"/home", "/root", "/srv", "/var/www", "/opt"}, "darwin": {"/Users"}, "windows": {`C:\Users`}}
	shared := map[string][]string{"linux": {"/home", "/srv", "/var/www", "/opt", "/etc"}, "darwin": {"/Users", "/etc", "/opt"}, "windows": {`C:\Users`, `C:\inetpub`}}
	base := func(id, name, desc string, patterns []string, roots map[string][]string) store.RevealRule {
		return store.RevealRule{ID: id, Name: name, Description: desc, Kind: "rule", Enabled: false, GroupIDs: []string{},
			Roots: roots, Exclude: []string{}, Extensions: []string{}, MaxSizeBytes: 5 << 20, PatternIDs: patterns,
			CustomPatterns: []proto.RevealPattern{}, PatternGroups: []proto.RevealGroup{}, MinMatches: 1, IntervalHours: 24, Snippets: true}
	}
	return []store.RevealRule{
		base("template-pci", "PCI DSS — payment card numbers", "Card numbers at rest in documents, spreadsheets, logs and exports. Confirmed by the Luhn check, so a version string with sixteen digits is not a finding.", []string{"credit_card"}, home),
		base("template-hipaa", "HIPAA / PII — identifiers", "Social Security numbers, phone numbers and email addresses in the places people keep documents.", []string{"ssn_us", "phone_us", "email"}, home),
		base("template-gdpr", "GDPR — personal data", "Email addresses, phone numbers and bank account numbers in user data.", []string{"email", "phone_us", "iban"}, home),
		base("template-secrets", "Secrets — keys, tokens and passwords", "Private keys, cloud access keys, GitHub tokens, JWTs and passwords assigned in configuration files. Looks in /etc and web roots as well as home directories.", []string{"private_key", "aws_access_key", "github_token", "jwt", "password_assignment"}, shared),
	}
}

// revealPatternsResponse is what GET /api/reveal/patterns answers.
type revealPatternsResponse struct {
	Patterns []proto.RevealPattern `json:"patterns"`
}

func (s *Server) handleRevealPatterns(w http.ResponseWriter, r *http.Request) {
	writeJSONResponse(w, revealPatternsResponse{Patterns: reveal.Builtin()})
}

// revealTemplatesResponse is what GET /api/reveal/templates answers.
type revealTemplatesResponse struct {
	Templates []store.RevealRule `json:"templates"`
}

func (s *Server) handleRevealTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSONResponse(w, revealTemplatesResponse{Templates: revealTemplates()})
}

// revealRulesResponse is what GET /api/reveal/rules answers.
type revealRulesResponse struct {
	Rules []store.RevealRule `json:"rules"`
}

func (s *Server) handleRevealRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListRevealRules(r.Context())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSONResponse(w, revealRulesResponse{Rules: rules})
}

const (
	revealMaxGroups = 20
	revealMaxWithin = 10000 // characters; "near" stops meaning anything well before
)

// validateRevealRule is the server's own check, run before anything is
// stored and again before anything is sent: a rule that cannot compile on
// the server would not compile on the agent either, and the agent is the
// wrong place to find that out.
func validateRevealRule(rule *store.RevealRule) error {
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.Name == "" {
		return fmt.Errorf("a rule needs a name")
	}
	if len(rule.PatternIDs) == 0 && len(rule.CustomPatterns) == 0 {
		return fmt.Errorf("a rule needs at least one pattern")
	}
	roots := 0
	for os, list := range rule.Roots {
		clean := list[:0]
		for _, p := range list {
			if p = strings.TrimSpace(p); p != "" {
				clean = append(clean, p)
			}
		}
		rule.Roots[os] = clean
		roots += len(clean)
	}
	if roots == 0 {
		return fmt.Errorf("a rule needs at least one root path for some operating system")
	}
	known := map[string]bool{}
	for _, p := range reveal.Builtin() {
		known[p.ID] = true
	}
	inRule := map[string]bool{}
	for _, id := range rule.PatternIDs {
		inRule[id] = true
		if !known[id] {
			return fmt.Errorf("unknown pattern %q", id)
		}
	}
	for i := range rule.CustomPatterns {
		c := &rule.CustomPatterns[i]
		c.Regex = strings.TrimSpace(c.Regex)
		if c.ID == "" {
			c.ID = "custom-" + idgen.New("")
		}
		if c.Name == "" {
			c.Name = c.Regex
		}
		if c.Regex == "" {
			return fmt.Errorf("custom pattern %q has no expression", c.Name)
		}
		if _, err := regexp.Compile(c.Regex); err != nil {
			return fmt.Errorf("custom pattern %q: %v", c.Name, err)
		}
		if c.Validate == reveal.FileHash && rule.Kind != "quick" {
			return fmt.Errorf("custom pattern %q: only a quick search can look for a file by its hash", c.Name)
		}
		if known[c.ID] {
			return fmt.Errorf("custom pattern %q: another pattern has the id %q", c.Name, c.ID)
		}
		known[c.ID], inRule[c.ID] = true, true
	}
	if len(rule.PatternGroups) > revealMaxGroups {
		return fmt.Errorf("a rule can have at most %d pattern groups", revealMaxGroups)
	}
	for i := range rule.PatternGroups {
		g := &rule.PatternGroups[i]
		if g.Within == 0 {
			g.Within = 200
		}
		if g.Within < 0 || g.Within > revealMaxWithin {
			return fmt.Errorf("pattern group %d: the distance must be between 1 and %d characters", i+1, revealMaxWithin)
		}
		seen := map[string]bool{}
		for _, id := range g.Patterns {
			if !inRule[id] {
				return fmt.Errorf("pattern group %d names %q, which is not one of the rule's patterns", i+1, id)
			}
			seen[id] = true
		}
		if len(seen) != len(g.Patterns) || len(seen) < 2 || len(seen) > 5 {
			return fmt.Errorf("pattern group %d needs two to five different patterns", i+1)
		}
	}
	if rule.MaxSizeBytes <= 0 {
		rule.MaxSizeBytes = 5 << 20
	}
	if rule.MinMatches <= 0 {
		rule.MinMatches = 1
	}
	if rule.IntervalHours <= 0 {
		rule.IntervalHours = 24
	}
	for i, e := range rule.Extensions {
		rule.Extensions[i] = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), "."))
	}
	return nil
}

// saveRevealRuleRequest is the body of POST /api/reveal/rules, which updates
// the rule whose id it carries.
type saveRevealRuleRequest struct {
	store.RevealRule
	// Enabled left out of an update stays as it is. A new rule is then on if
	// it names computer groups; one without any looks at every endpoint, and
	// is saved switched off.
	Enabled *bool `json:"enabled"`
}

func (s *Server) handleSaveRevealRule(w http.ResponseWriter, r *http.Request) {
	var req saveRevealRuleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid rule: "+err.Error(), 400)
		return
	}
	rule := req.RevealRule
	now, err := s.store.GetRevealRule(r.Context(), rule.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Left out, the groups stay: none means every endpoint.
	if now != nil && rule.GroupIDs == nil {
		rule.GroupIDs = now.GroupIDs
	}
	switch {
	case req.Enabled != nil:
		rule.Enabled = *req.Enabled
	case now != nil:
		rule.Enabled = now.Enabled
	default:
		rule.Enabled = len(rule.GroupIDs) > 0
	}
	rule.Kind = "rule"
	if err := validateRevealRule(&rule); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	who := auth.CurrentUser(r.Context()).Username
	if rule.ID == "" || strings.HasPrefix(rule.ID, "template-") {
		rule.ID = idgen.New("rvl-")
	}
	rule.CreatedBy = who
	if now != nil {
		if rule.CreatedBy, err = s.revealRuleAuthor(r.Context(), now.CreatedBy); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if err := s.store.UpsertRevealRule(r.Context(), rule); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "reveal.rule_save", Actor: who, Target: rule.ID, Severity: "notice",
		Detail: map[string]any{"name": rule.Name, "patterns": len(rule.PatternIDs) + len(rule.CustomPatterns), "enabled": rule.Enabled}})
	saved, _ := s.store.GetRevealRule(r.Context(), rule.ID)
	writeJSONResponse(w, saved)
}

// revealRuleAuthor is who a stored rule runs as once the caller has saved
// it: its author, or the caller when that account is gone or inactive. The
// scheduler pauses such a rule until somebody with an account saves it.
func (s *Server) revealRuleAuthor(ctx context.Context, author string) (string, error) {
	_, active, err := s.endpointActionAuthor(ctx, author)
	if u := auth.CurrentUser(ctx); err == nil && !active && u != nil {
		return u.Username, nil
	}
	return author, err
}

func (s *Server) handleDeleteRevealRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteRevealRule(r.Context(), id); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "reveal.rule_delete", Actor: auth.CurrentUser(r.Context()).Username, Target: id, Severity: "notice"})
	w.WriteHeader(204)
}

// runRevealRuleRequest is the body of POST /api/reveal/rules/{id}/run.
type runRevealRuleRequest struct {
	AgentIDs []string `json:"agent_ids"`
	// Full reads every file again instead of taking the results of unchanged
	// files from the endpoint's index.
	Full bool `json:"full"`
}

// runRevealRuleResponse is what POST /api/reveal/rules/{id}/run answers.
type runRevealRuleResponse struct {
	Dispatched int `json:"dispatched"`
	Skipped    int `json:"skipped"` // endpoints the run was meant for and did not reach
}

func (s *Server) handleRunRevealRule(w http.ResponseWriter, r *http.Request) {
	rule, err := s.store.GetRevealRule(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if rule == nil {
		http.NotFound(w, r)
		return
	}
	who := auth.CurrentUser(r.Context()).Username
	// An optional list narrows "scan now" to chosen endpoints; without it
	// the rule's own targets apply.
	var req runRevealRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid JSON body", 400)
		return
	}
	var only map[string]bool
	if len(req.AgentIDs) > 0 {
		only = map[string]bool{}
		for _, id := range req.AgentIDs {
			only[id] = true
		}
	}
	sent, skipped, err := s.dispatchRevealRule(r.Context(), *rule, only, true, req.Full)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.announceRevealScan(r.Context(), *rule, sent, skipped)
	s.audit(r.Context(), auditEvent{Action: "reveal.scan", Actor: who, Target: rule.ID, Severity: "notice",
		Detail: map[string]any{"name": rule.Name, "dispatched": sent, "skipped": skipped, "endpoints": req.AgentIDs, "full": req.Full}})
	writeJSONResponse(w, runRevealRuleResponse{Dispatched: sent, Skipped: skipped})
}

// revealSearchRequest is the body of POST /api/reveal/search.
type revealSearchRequest struct {
	Query string `json:"query" api:"required"`
	Regex bool   `json:"regex"`
	// Hash looks for whole files instead of text: Query is one or more
	// SHA-256 hashes, up to 100, separated by spaces or commas. Files of
	// every type are compared unless Extensions names some. Needs agent
	// 1.15.0.
	Hash bool `json:"hash"`
	// Full reads every file again instead of taking the hashes of unchanged
	// files from the endpoint's index. A search for text always reads them.
	Full bool `json:"full"`
	// AgentIDs and GroupIDs choose the endpoints. With neither, the search
	// goes to every online endpoint the caller may act on.
	AgentIDs   []string `json:"agent_ids"`
	GroupIDs   []string `json:"group_ids"`
	Roots      []string `json:"roots"`
	Extensions []string `json:"extensions"`
	// MaxSizeMB leaves out larger files. A search for text reads 8 MB of a
	// file at most and looks at files up to 5 MB by default. A search by hash
	// compares files up to 8 MB by default and up to 2048 when asked, which
	// needs agent 1.16.0; an earlier one stays at 8.
	MaxSizeMB int `json:"max_size_mb"`
}

// revealSearchResponse is what POST /api/reveal/search answers.
type revealSearchResponse struct {
	Dispatched int    `json:"dispatched"`
	RuleID     string `json:"rule_id"`
	Skipped    int    `json:"skipped"` // endpoints the search was meant for and did not reach
}

// handleRevealSearch is the quick search: one string or expression, sent
// now as a throwaway rule. It lives a day. It goes to the endpoints in
// agent_ids and group_ids, or with neither to every online endpoint; the
// action gate narrows either to those the caller may act on.
func (s *Server) handleRevealSearch(w http.ResponseWriter, r *http.Request) {
	var req revealSearchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	req.Query = strings.TrimSpace(req.Query)
	var hashes []proto.RevealPattern
	if len(req.Query) < 3 {
		http.Error(w, "the search needs at least three characters", 400)
		return
	}
	expr := req.Query
	if req.Hash {
		var err error
		if hashes, err = revealHashPatterns(req.Query); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.MaxSizeMB <= 0 {
			req.MaxSizeMB = revealMaxFileMB
		}
		if req.MaxSizeMB > proto.RevealHashMaxMB {
			http.Error(w, fmt.Sprintf("a search by hash compares files up to %d MB", proto.RevealHashMaxMB), 400)
			return
		}
	} else if !req.Regex {
		expr = "(?i)" + regexp.QuoteMeta(req.Query)
	} else if _, err := regexp.Compile(expr); err != nil {
		http.Error(w, "not a valid expression: "+err.Error(), 400)
		return
	}
	roots := map[string][]string{"linux": {"/home", "/root", "/srv", "/var/www", "/opt", "/etc"}, "darwin": {"/Users", "/etc", "/opt"}, "windows": {`C:\Users`}}
	if len(req.Roots) > 0 {
		for os := range roots {
			roots[os] = req.Roots
		}
	}
	who := auth.CurrentUser(r.Context()).Username
	rule := store.RevealRule{ID: idgen.New(proto.RevealQuickPrefix), Name: "Quick search: " + req.Query, Kind: "quick", Enabled: false,
		GroupIDs: req.GroupIDs, Roots: roots, Exclude: []string{}, Extensions: req.Extensions, MaxSizeBytes: int64(req.MaxSizeMB) << 20,
		PatternIDs: []string{}, CustomPatterns: []proto.RevealPattern{{ID: "quick", Name: req.Query, Regex: expr}},
		MinMatches: 1, IntervalHours: 24, Snippets: true, CreatedBy: who}
	if req.Hash {
		rule.Name, rule.CustomPatterns = "Quick search: "+hashes[0].Regex, hashes
		if len(hashes) > 1 {
			rule.Name += fmt.Sprintf(" and %d more", len(hashes)-1)
		}
	}
	if rule.GroupIDs == nil {
		rule.GroupIDs = []string{}
	}
	if rule.Extensions == nil {
		rule.Extensions = []string{}
	}
	if err := validateRevealRule(&rule); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	rule.Kind = "quick"
	if err := s.store.UpsertRevealRule(r.Context(), rule); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	only := map[string]bool{}
	for _, id := range req.AgentIDs {
		only[id] = true
	}
	sent, skipped, err := s.dispatchRevealRule(r.Context(), rule, only, true, req.Full)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.announceRevealScan(r.Context(), rule, sent, skipped)
	s.audit(r.Context(), auditEvent{Action: "reveal.search", Actor: who, Target: rule.ID, Severity: "notice",
		Detail: map[string]any{"query": req.Query, "regex": req.Regex, "hash": req.Hash, "full": req.Full, "dispatched": sent}})
	writeJSONResponse(w, revealSearchResponse{RuleID: rule.ID, Dispatched: sent, Skipped: skipped})
}

const (
	revealMaxHashes = 100
	revealMaxFileMB = 8 // what an agent reads of one file at the most
)

var revealHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// revealHashPatterns turns the hashes somebody typed into patterns of a search
// for whole files (reveal.FileHash).
func revealHashPatterns(query string) ([]proto.RevealPattern, error) {
	var out []proto.RevealPattern
	seen := map[string]bool{}
	for _, h := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' }) {
		if !revealHashRe.MatchString(h) {
			return nil, fmt.Errorf("%q is not a SHA-256 hash (64 hexadecimal digits); MD5 and SHA-1 are not supported", safeTruncate(h, 80))
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, proto.RevealPattern{ID: fmt.Sprintf("quick-%d", len(out)+1), Name: h, Regex: h, Validate: reveal.FileHash})
		}
	}
	if len(out) == 0 || len(out) > revealMaxHashes {
		return nil, fmt.Errorf("a search takes 1 to %d hashes", revealMaxHashes)
	}
	return out, nil
}

// revealResultsResponse is what GET /api/reveal/results answers.
type revealResultsResponse struct {
	Matches []store.RevealMatch `json:"matches"`
	// Total is how many findings fit the filters; matches stops at 2000.
	Total int `json:"total"`
}

func (s *Server) handleRevealResults(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// What a scan found on an endpoint is as sensitive as the endpoint:
	// management rights bound what is read, as they bound what is scanned.
	scope, err := s.endpointScope(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, total, err := s.store.ListRevealMatches(r.Context(), store.RevealMatchFilter{
		RuleID: q.Get("rule"), AgentID: q.Get("agent"), PatternID: q.Get("pattern"), Hostname: strings.TrimSpace(q.Get("host")), ConfirmedOnly: q.Get("confirmed") == "1", Scope: scopeIDs(scope)})
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSONResponse(w, revealResultsResponse{Matches: rows, Total: total})
}

// revealScansResponse is what GET /api/reveal/scans answers.
type revealScansResponse struct {
	Scans []store.RevealScan `json:"scans"`
}

func (s *Server) handleRevealScans(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListRevealScans(r.Context(), r.URL.Query().Get("rule"))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	scope, err := s.endpointScope(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if scope != nil {
		kept := rows[:0:0]
		for _, sc := range rows {
			if scope[sc.AgentID] {
				kept = append(kept, sc)
			}
		}
		rows = kept
	}
	writeJSONResponse(w, revealScansResponse{Scans: rows})
}

// revealOverviewResponse is what GET /api/reveal/overview answers.
type revealOverviewResponse struct {
	Endpoints    int                 `json:"endpoints"`
	PatternNames map[string]string   `json:"pattern_names"`
	Rules        int                 `json:"rules"`         // rules, not quick searches
	RulesEnabled int                 `json:"rules_enabled"` // of those, enabled
	Summary      store.RevealSummary `json:"summary"`
}

func (s *Server) handleRevealOverview(w http.ResponseWriter, r *http.Request) {
	// Management rights bound the counts and the hostnames, as they bound the
	// results they summarise.
	scope, err := s.endpointScope(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var visible []string // nil: every endpoint
	if scope != nil {
		visible = make([]string, 0, len(scope))
		for id, in := range scope {
			if in {
				visible = append(visible, id)
			}
		}
	}
	summary, err := s.store.RevealSummary(r.Context(), visible)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	rules, err := s.store.ListRevealRules(r.Context())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	agents, err := s.store.ListAgents(r.Context(), s.staleAfter())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if scope != nil {
		agents = slices.DeleteFunc(agents, func(a store.AgentRecord) bool { return !scope[a.AgentID] })
	}
	// Quick searches are kept as rules of kind "quick", but the tile reads
	// "Rules enabled n / m" and the Rules tab leaves them out, so both
	// counts do.
	total, enabled := 0, 0
	for _, rl := range rules {
		if rl.Kind != "rule" {
			continue
		}
		total++
		if rl.Enabled {
			enabled++
		}
	}
	names := map[string]string{}
	for _, p := range reveal.Builtin() {
		names[p.ID] = p.Name
	}
	writeJSONResponse(w, revealOverviewResponse{
		Summary: summary, Rules: total, RulesEnabled: enabled, Endpoints: len(agents), PatternNames: names,
	})
}

// ---- dispatch ----

// errRevealAuthorGone: an unattended run whose rule has no active author
// to act as.
var errRevealAuthorGone = errors.New("the rule's author no longer exists or is inactive")

// revealTarget is an endpoint a run sends a scan to, with the roots for
// its OS.
type revealTarget struct {
	agent store.AgentRecord
	roots []string
}

// revealInScope reports whether a run may scan an endpoint: it is in the
// rule's groups (inGroups nil: the rule has none) and among the endpoints
// asked for (only empty: all of them).
func revealInScope(agentID string, inGroups, only map[string]bool) bool {
	return (inGroups == nil || inGroups[agentID]) && (len(only) == 0 || only[agentID])
}

// planRevealRun decides which endpoints of the fleet a run of rule sends a
// scan to. A run is meant for the endpoints asked for (only), or when none
// were, the rule's groups. One of those is skipped when it is outside the
// rule's groups, offline, outside what the run may act on (allowed, nil
// when nothing was narrowed), has no roots for its OS, or -- unless forced
// -- was scanned for this rule recently (last). An endpoint the run is not
// meant for is neither sent nor skipped: skipped is what the run missed.
func planRevealRun(rule store.RevealRule, agents []store.AgentRecord, inGroups, only, allowed map[string]bool,
	last map[string]store.RevealScan, force bool, now time.Time) (send []revealTarget, skipped int) {
	for _, a := range agents {
		meantFor := only[a.AgentID]
		if len(only) == 0 {
			meantFor = inGroups == nil || inGroups[a.AgentID]
		}
		if !meantFor {
			continue
		}
		if !revealInScope(a.AgentID, inGroups, only) || !a.Online || (allowed != nil && !allowed[a.AgentID]) {
			skipped++
			continue
		}
		roots := rule.Roots[a.OS]
		if len(roots) == 0 {
			skipped++
			continue
		}
		if !force {
			if sc, ok := last[a.AgentID]; ok {
				switch {
				case sc.FinishedAt == nil && now.Sub(sc.DispatchedAt) < 2*time.Hour:
					skipped++ // still running, or recently sent and not yet reported
					continue
				case sc.Error != "" && now.Sub(sc.DispatchedAt) < 15*time.Minute:
					// A scan that never ran -- an agent too old for the
					// command, say -- is tried again soon, not next day.
					// The first fleet-wide tick landed before the agents
					// had been updated and would otherwise have parked
					// thirty-eight endpoints for twenty-four hours.
					skipped++
					continue
				case sc.Error == "" && sc.FinishedAt != nil && now.Sub(sc.DispatchedAt) < time.Duration(rule.IntervalHours)*time.Hour:
					skipped++
					continue
				}
			}
		}
		send = append(send, revealTarget{agent: a, roots: roots})
	}
	return send, skipped
}

// dispatchRevealRule sends one job per endpoint planRevealRun picks; an
// endpoint that refuses it is skipped as well. The scan record is written
// before the command, so a report arriving for an unknown scan cannot
// happen and "running" is visible at once.
func (s *Server) dispatchRevealRule(ctx context.Context, rule store.RevealRule, only map[string]bool, force, full bool) (sent, skipped int, err error) {
	if s.nc == nil && s.agentRequest == nil {
		return 0, 0, fmt.Errorf("no message bus")
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return 0, 0, err
	}
	var inGroups map[string]bool
	if len(rule.GroupIDs) > 0 {
		inGroups, err = s.agentsInGroups(ctx, rule.GroupIDs)
		if err != nil {
			return 0, 0, err
		}
	}
	// Access control at dispatch, not only when the rule was saved. An
	// unattended run acts with the rule author's management rights (which
	// may have shrunk since) and inside the reveal action group, which
	// binds everyone; a run somebody asked for acts with theirs. A rule
	// whose author is gone does not run.
	pctx := ctx
	if auth.CurrentUser(ctx) == nil {
		var ok bool
		if pctx, ok, err = s.endpointActionAuthor(ctx, rule.CreatedBy); err != nil {
			return 0, 0, err // tried again in a minute; the rule is not paused for it
		} else if !ok {
			return 0, 0, errRevealAuthorGone
		}
	}
	candidates := make([]string, 0, len(agents))
	for _, a := range agents {
		if a.Online && revealInScope(a.AgentID, inGroups, only) {
			candidates = append(candidates, a.AgentID)
		}
	}
	allowedIDs, dropped, err := s.narrowTargets(pctx, "reveal", candidates)
	if err != nil {
		return 0, 0, err
	}
	var allowed map[string]bool
	if dropped > 0 {
		allowed = make(map[string]bool, len(allowedIDs))
		for _, id := range allowedIDs {
			allowed[id] = true
		}
		s.logger.Info("reveal: targets narrowed by access control", "rule", rule.Name, "created_by", rule.CreatedBy, "dropped", dropped, "remaining", len(allowedIDs))
	}
	scans, err := s.store.ListRevealScans(ctx, rule.ID)
	if err != nil {
		return 0, 0, err
	}
	last := map[string]store.RevealScan{}
	for _, sc := range scans {
		last[sc.AgentID] = sc
	}
	patterns := revealPatternsFor(rule)
	if len(patterns) == 0 {
		return 0, 0, fmt.Errorf("the rule has no patterns")
	}

	send, skipped := planRevealRun(rule, agents, inGroups, only, allowed, last, force, time.Now())
	levels, err := s.store.RevealLevels(ctx)
	if err != nil {
		return 0, 0, err
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, revealDispatchConcurrency)
	for _, t := range send {
		a, roots := t.agent, t.roots
		job := proto.RevealJob{ScanID: idgen.New("scan-"), RuleID: rule.ID, RuleName: rule.Name, Roots: roots, Exclude: rule.Exclude,
			Extensions: rule.Extensions, MaxSizeBytes: rule.MaxSizeBytes, ModifiedWithinDays: rule.ModifiedWithinDays,
			Patterns: patterns, MinMatches: rule.MinMatches, RequirePairs: rule.RequirePairs, PatternGroups: rule.PatternGroups,
			MaxFiles: 200000, TimeBudgetSeconds: 900, Snippets: rule.Snippets, Full: full}
		job, note, refusal := revealJobFor(job, levels[a.AgentID])
		wg.Add(1)
		go func(a store.AgentRecord, job proto.RevealJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// notStarted records why there will be no report.
			notStarted := func(why string) {
				now := time.Now().UTC().Format(time.RFC3339)
				_ = s.store.RecordRevealReport(ctx, proto.RevealReport{ScanID: job.ScanID, RuleID: rule.ID, AgentID: a.AgentID,
					Started: now, Finished: now, Error: why}, time.Time{})
			}
			cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			if err := s.store.MarkRevealDispatched(ctx, rule.ID, a.AgentID, job.ScanID, note); err != nil {
				s.logger.Warn("reveal: could not record dispatch", "rule", rule.Name, "hostname", a.Hostname, "error", err)
			}
			if refusal != "" {
				notStarted(refusal)
				mu.Lock()
				defer mu.Unlock()
				skipped++
				return
			}
			res, err := s.askRevealAgent(cctx, a.AgentID, proto.AgentCommand{Cmd: "reveal_scan", Reveal: &job})
			mu.Lock()
			defer mu.Unlock()
			if err != nil || !res.OK {
				skipped++
				detail := res.Error
				if err != nil {
					detail = err.Error()
				}
				// An agent that predates reveal_scan answers "unknown
				// command"; say so where the scans page can see it.
				notStarted("not started: " + detail)
				return
			}
			sent++
		}(a, job)
	}
	wg.Wait()
	return sent, skipped, nil
}

func (s *Server) askRevealAgent(ctx context.Context, agentID string, cmd proto.AgentCommand) (res proto.AgentCommandResult, err error) {
	payload, _ := json.Marshal(cmd)
	var data []byte
	if s.agentRequest != nil {
		data, err = s.agentRequest(ctx, bnats.Cmd(agentID), payload)
	} else {
		var msg *gonats.Msg
		if msg, err = s.nc.RequestWithContext(ctx, bnats.Cmd(agentID), payload); err == nil {
			data = msg.Data
		}
	}
	if err == nil {
		_ = json.Unmarshal(data, &res)
	}
	return res, err
}

// The first agents that report AgentSettings.RevealLevel 1, 2 and 3.
const (
	revealLevel1Agent = "1.11.0"
	revealLevel2Agent = "1.15.0"
	revealLevel3Agent = "1.30.0"
)

// revealJobFor is a job as an agent of that level can run it. An older agent
// ignores pattern groups, so it would report files that do not meet them, and
// takes a PDF's raw bytes for text: refusal is why it is not sent the job at
// all, note what it is sent without. Neither may look like a clean result.
func revealJobFor(job proto.RevealJob, level int) (_ proto.RevealJob, note, refusal string) {
	if level < 2 && slices.ContainsFunc(job.Patterns, func(p proto.RevealPattern) bool { return p.Validate == reveal.FileHash }) {
		return job, "", "not supported: a search for a file by its hash needs agent " + revealLevel2Agent
	}
	if level >= 1 {
		return job, "", ""
	}
	if len(job.PatternGroups) > 0 {
		return job, "", "not supported: a rule with pattern groups needs agent " + revealLevel1Agent
	}
	note = "PDF files were not read; that needs agent " + revealLevel1Agent
	if len(job.Extensions) == 0 {
		return job, note, ""
	}
	kept := make([]string, 0, len(job.Extensions))
	for _, e := range job.Extensions {
		if !strings.EqualFold(strings.TrimPrefix(e, "."), "pdf") {
			kept = append(kept, e)
		}
	}
	switch len(kept) {
	case len(job.Extensions):
		return job, "", ""
	case 0: // an empty list would mean the default set
		return job, "", "not supported: reading PDF files needs agent " + revealLevel1Agent
	}
	job.Extensions = kept
	return job, note, ""
}

func revealPatternsFor(rule store.RevealRule) []proto.RevealPattern {
	want := map[string]bool{}
	for _, id := range rule.PatternIDs {
		want[id] = true
	}
	var out []proto.RevealPattern
	for _, p := range reveal.Builtin() {
		if want[p.ID] {
			out = append(out, p)
		}
	}
	return append(out, rule.CustomPatterns...)
}

// recordRevealReport is the consumer's half: a report published by an
// agent as a "reveal" snapshot.
func (s *Server) recordRevealReport(ctx context.Context, snap proto.SensorSnapshot, streamAt time.Time) error {
	var rep proto.RevealReport
	if err := json.Unmarshal(snap.Data, &rep); err != nil {
		return fmt.Errorf("malformed reveal report: %w", err)
	}
	if rep.AgentID == "" {
		rep.AgentID = snap.AgentID
	}
	if rep.AgentID != snap.AgentID {
		s.logger.Warn("discarding a reveal report that names another endpoint", "agent_id", snap.AgentID, "claimed", rep.AgentID)
		return errDiscard
	}
	if err := s.store.RecordRevealReport(ctx, rep, streamAt); err != nil {
		return err
	}
	if len(rep.Matches) > 0 {
		s.logger.Info("reveal report", "agent_id", rep.AgentID, "rule", rep.RuleID, "files_matched", rep.FilesMatched, "matches", len(rep.Matches))
	}
	return nil
}

// forgetRevealIndexes has the index deleted on endpoints Reveal no longer
// covers: no enabled rule would be sent to them now, by its groups, its folders,
// its author's rights and the Reveal action group, and nobody has scanned them
// for a day. An endpoint that is offline is asked when it is back; one that never
// is deletes the index itself after a while.
func (s *Server) forgetRevealIndexes(ctx context.Context) error {
	if s.nc == nil && s.agentRequest == nil {
		return nil
	}
	holders, err := s.store.RevealIndexHolders(ctx)
	if err != nil || len(holders) == 0 {
		return err
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return err
	}
	osOf := map[string]string{} // of the endpoints not covered so far
	for _, a := range agents {
		if a.Online && slices.Contains(holders, a.AgentID) {
			osOf[a.AgentID] = a.OS
		}
	}
	scans, err := s.store.ListRevealScans(ctx, "")
	if err != nil {
		return err
	}
	for _, sc := range scans {
		if time.Since(sc.DispatchedAt) < 24*time.Hour {
			delete(osOf, sc.AgentID)
		}
	}
	rules, err := s.store.ListRevealRules(ctx)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if rule.Kind != "rule" || !rule.Enabled || len(osOf) == 0 {
			continue
		}
		pctx, ok := s.endpointActionPrincipal(ctx, rule.CreatedBy)
		if !ok {
			continue
		}
		var inGroups map[string]bool
		if len(rule.GroupIDs) > 0 {
			if inGroups, err = s.agentsInGroups(ctx, rule.GroupIDs); err != nil {
				return err
			}
		}
		var in []string
		for id, os := range osOf {
			if revealInScope(id, inGroups, nil) && len(rule.Roots[os]) > 0 {
				in = append(in, id)
			}
		}
		if in, _, err = s.narrowTargets(pctx, "reveal", in); err != nil {
			return err
		}
		for _, id := range in {
			delete(osOf, id)
		}
	}
	for id := range osOf {
		cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		res, err := s.askRevealAgent(cctx, id, proto.AgentCommand{Cmd: proto.CmdRevealForget})
		cancel()
		if err != nil || !res.OK {
			s.logger.Warn("reveal: an endpoint did not delete its index", "agent_id", id, "error", err, "detail", res.Error)
			continue
		}
		s.logger.Info("reveal: index deleted on an endpoint no rule covers", "agent_id", id)
	}
	return nil
}

// revealSchedulerLoop re-runs every enabled rule on its interval and
// retires day-old quick searches.
func (s *Server) revealSchedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	lastPurge := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		rules, err := s.store.ListRevealRules(ctx)
		if err != nil {
			continue
		}
		for _, rule := range rules {
			if rule.Kind != "rule" || !rule.Enabled {
				continue
			}
			sent, skipped, err := s.dispatchRevealRule(ctx, rule, nil, false, false)
			if errors.Is(err, errRevealAuthorGone) {
				// Paused rather than warned about every minute: it runs
				// again once somebody with an account saves it.
				off := rule
				off.Enabled = false
				if uerr := s.store.UpsertRevealRule(ctx, off); uerr != nil {
					s.logger.Warn("reveal: pausing rule failed", "rule", rule.Name, "error", uerr)
				}
				s.logger.Warn("reveal: rule paused, its author no longer exists or is inactive", "rule", rule.Name, "created_by", rule.CreatedBy)
				s.audit(ctx, auditEvent{Action: "reveal_rule.paused", Actor: "system", Target: rule.Name, Severity: "warning",
					Detail: map[string]any{"id": rule.ID, "created_by": rule.CreatedBy,
						"reason": "the rule's author no longer exists or is inactive; save it again under an active account"}})
			} else if err != nil {
				s.logger.Warn("reveal: scheduled dispatch failed", "rule", rule.Name, "error", err)
			} else if sent > 0 {
				s.logger.Info("reveal: scheduled scans dispatched", "rule", rule.Name, "endpoints", sent)
				s.announceRevealScan(ctx, rule, sent, skipped)
			}
		}
		if time.Since(lastPurge) > time.Hour {
			lastPurge = time.Now()
			if n, err := s.store.PurgeQuickSearches(ctx, 24*time.Hour); err == nil && n > 0 {
				s.logger.Info("reveal: retired quick searches", "count", n)
			}
			if n, err := s.store.PurgeOrphanedRevealMatches(ctx); err != nil {
				s.logger.Warn("reveal: forgetting deleted endpoints' findings failed", "error", err)
			} else if n > 0 {
				s.logger.Info("reveal: forgot deleted endpoints' findings", "count", n)
			}
			if err := s.forgetRevealIndexes(ctx); err != nil {
				s.logger.Warn("reveal: removing the index of endpoints no longer covered failed", "error", err)
			}
			if err := s.store.PurgeRevealFiles(ctx, revealFilesKept); err != nil {
				s.logger.Warn("reveal: forgetting old labels and file actions failed", "error", err)
			}
		}
	}
}
