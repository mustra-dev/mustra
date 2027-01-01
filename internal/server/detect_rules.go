package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
	"github.com/mustra-dev/mustra/internal/store"
	"github.com/mustra-dev/mustra/internal/yara"
)

// Detection rules: YARA and Sigma, imported as text and turned into
// ordinary findings.
//
// The two run in different places because they read different things.
// A YARA rule reads file contents, which only the endpoint has, so it is
// sent to the agent with a list of paths and the agent reports which files
// matched (yarascan.go on the agent). A Sigma rule reads events, which the
// server already receives (process starts, file events, the network, DNS
// and registry recorders), so it is evaluated here as each event arrives,
// beside Signals. Either way a hit is a row in rule_findings, a console
// notification and an "alert" event to the integrations.

// --- parsing ---------------------------------------------------------------

// ruleError is a refusal with where it is.
type ruleError struct {
	Kind string `json:"kind"`
	// Rule is the YARA rule name or Sigma title, when the error was found
	// inside one.
	Rule string `json:"rule,omitempty"`
	// Doc is the Sigma document number within the text, 1-based.
	Doc     int    `json:"doc,omitempty"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

type parsedRule struct {
	Kind        string
	Name        string
	Source      string
	Severity    string
	Tags        []string
	Description string
	Logsource   string
	Fields      []string
	Counts      string // of a Sigma rule about more than one event, in words
}

var (
	looksYARA  = regexp.MustCompile(`(?m)^\s*(import\s+"|include\s+"|((private|global)\s+)*rule\s+[A-Za-z_])`)
	looksSigma = regexp.MustCompile(`(?m)^(title|detection|logsource)\s*:`)
)

// detectRuleKind guesses the language of pasted text: "yara", "sigma" or "".
func detectRuleKind(text string) string {
	switch {
	case looksSigma.MatchString(text):
		return store.RuleKindSigma
	case looksYARA.MatchString(text):
		return store.RuleKindYARA
	}
	return ""
}

// severityFrom maps the words rule authors use onto mustra's three.
func severityFrom(word, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "critical", "high", "severe":
		return "critical"
	case "medium", "warning", "moderate":
		return "warning"
	case "low", "info", "informational":
		return "info"
	}
	return fallback
}

// parsedText is what became of a text of rules.
type parsedText struct {
	kind  string
	rules []parsedRule
	errs  []ruleError
	// notes are remarks that stop nothing.
	notes []string
}

// parseDetectionRules compiles text of the given kind (or the guessed
// one).
func parseDetectionRules(kind, text string) parsedText {
	if kind == "" {
		kind = detectRuleKind(text)
	}
	var out []parsedRule
	var errs []ruleError
	notes := []string{}
	switch kind {
	case store.RuleKindYARA:
		rs, yerrs := yara.Parse(text)
		for _, e := range yerrs {
			errs = append(errs, ruleError{Kind: kind, Rule: e.Rule, Line: e.Line, Column: e.Col, Message: e.Msg})
		}
		for _, r := range rs.Rules {
			out = append(out, parsedRule{Kind: kind, Name: r.Name, Source: r.Source,
				Severity: severityFrom(r.MetaString("severity"), ""), Tags: append([]string{}, r.Tags...),
				Description: r.MetaString("description")})
		}
		unused := rs.Unused()
		switch {
		case len(rs.Rules) == 0 && len(yerrs) == 0 && len(unused) > 0:
			errs = append(errs, ruleError{Kind: kind, Line: 1, Column: 1,
				Message: "every rule here is private, so there is none to report: a private rule is stored with the rules that use it"})
		case len(rs.Rules) == 0 && len(yerrs) == 0:
			errs = append(errs, ruleError{Kind: kind, Line: 1, Column: 1, Message: "no rules found"})
		case len(unused) > 0:
			notes = append(notes, "private rules that no other rule here uses are left out: "+safeTruncate(strings.Join(unused, ", "), 1000))
		}
	case store.RuleKindSigma:
		rules, serrs := sigma.Parse(text)
		for _, e := range serrs {
			errs = append(errs, ruleError{Kind: kind, Rule: e.Title, Doc: e.Doc, Line: e.Line, Column: e.Col, Message: e.Msg})
		}
		for _, r := range rules {
			p := parsedRule{Kind: kind, Name: r.Title, Source: r.Source,
				Severity: severityFrom(r.Level, ""), Tags: append([]string{}, r.Tags...),
				Description: r.Description, Logsource: r.Logsource.String(), Fields: r.Fields}
			if r.Count != nil {
				p.Counts = r.Count.String()
			}
			out = append(out, p)
		}
	default:
		errs = append(errs, ruleError{Line: 1, Column: 1, Message: "could not tell whether this is YARA or Sigma; choose the kind"})
	}
	if out == nil {
		out = []parsedRule{}
	}
	if errs == nil {
		errs = []ruleError{}
	}
	return parsedText{kind: kind, rules: out, errs: errs, notes: notes}
}

// --- Sigma on live events ---------------------------------------------------

type compiledSigma struct {
	store.DetectionRule
	rule *sigma.Rule
}

type detectCache struct {
	// loadMu has one load run at a time, so that an older list does not
	// replace a newer one.
	loadMu  sync.Mutex
	counter *sigma.Counter // see sigma_counts.go; set by the first load

	mu     sync.RWMutex
	at     time.Time
	sigma  map[string][]compiledSigma // event kind -> rules
	onSave bool                       // any enabled YARA rule scans on change

	osMu sync.Mutex
	os   map[string]agentOSEntry

	// kick has logFollowLoop look at the rules now.
	kickOnce sync.Once
	kick     chan struct{}

	changeMu sync.Mutex
	changes  map[string]*changedFiles // by agent
	// seen is the last file event there was at the last flush that left no
	// file waiting; marked is the one stored (settingYaraOnChangeMark).
	seen, marked int64
}

// changedFiles are the paths of one endpoint that wait for their scan on
// change, oldest first.
type changedFiles struct {
	paths   []string
	has     map[string]bool
	dropped int // more than yaraOnChangeQueue
}

type agentOSEntry struct {
	os string
	at time.Time
}

func (s *Server) loadDetectionRules(ctx context.Context, force bool) {
	c := &s.detect
	c.mu.RLock()
	fresh := !force && time.Since(c.at) < time.Minute
	c.mu.RUnlock()
	if fresh {
		return
	}
	c.loadMu.Lock()
	defer c.loadMu.Unlock()
	c.mu.RLock()
	fresh = !force && time.Since(c.at) < time.Minute
	c.mu.RUnlock()
	if fresh {
		return // loaded while this waited
	}
	list, err := s.store.ListDetectionRules(ctx, "")
	if err != nil {
		s.logger.Warn("load detection rules", "error", err)
		return
	}
	counting := map[string]*sigma.Rule{}
	bySigma := map[string][]compiledSigma{}
	onChange := false
	for _, r := range list {
		if !r.Enabled {
			continue
		}
		if r.Kind == store.RuleKindYARA {
			onChange = onChange || r.ScanOnChange
			continue
		}
		rules, errs := sigma.Parse(r.Source)
		// A correlation can come with rules that stand alone as well.
		i := len(rules) - 1
		for i > 0 && rules[i].Title != r.Name {
			i--
		}
		if len(errs) > 0 || i < 0 {
			s.logger.Warn("sigma rule does not compile; skipped", "rule", r.Name)
			continue
		}
		for _, kind := range rules[i].Kinds() {
			bySigma[kind] = append(bySigma[kind], compiledSigma{DetectionRule: r, rule: rules[i]})
		}
		counting[r.ID] = rules[i]
	}
	counter := s.sigmaCounter(ctx, counting)
	c.mu.Lock()
	c.sigma, c.onSave, c.at, c.counter = bySigma, onChange, time.Now(), counter
	c.mu.Unlock()
	if force {
		select {
		case c.rulesChanged() <- struct{}{}:
		default:
		}
	}
}

// agentOS is the endpoint's platform, cached: Sigma rules for one product
// must not fire on another's events, and this is asked per event.
func (s *Server) agentOS(ctx context.Context, agentID string) string {
	c := &s.detect
	c.osMu.Lock()
	if c.os == nil {
		c.os = map[string]agentOSEntry{}
	}
	e, ok := c.os[agentID]
	c.osMu.Unlock()
	if ok && time.Since(e.at) < 10*time.Minute {
		return e.os
	}
	// The OS (linux, windows, darwin), not the platform, which names the
	// distribution.
	osName, _, err := s.store.GetAgentOSArch(ctx, agentID)
	if err != nil {
		return ""
	}
	c.osMu.Lock()
	c.os[agentID] = agentOSEntry{os: osName, at: time.Now()}
	c.osMu.Unlock()
	return osName
}

// matchSigmaRules evaluates the enabled Sigma rules for this event kind,
// adds a finding to hits for each that matches and returns the first one's
// ID for the event row. As with signals, notification is on the first hit
// per (rule, endpoint); later hits raise the count.
func (s *Server) matchSigmaRules(ctx context.Context, hits *eventHits, agentID string, ev sigma.Event, summary string, count int, at time.Time) string {
	s.loadDetectionRules(ctx, false)
	s.detect.mu.RLock()
	rules, counter := s.detect.sigma[ev.Kind], s.detect.counter
	s.detect.mu.RUnlock()
	if len(rules) == 0 {
		return ""
	}
	ev.OS = s.agentOS(ctx, agentID)
	first := ""
	for _, cr := range rules {
		if !cr.rule.Match(ev) {
			continue
		}
		summary, count := summary, count
		var hit *sigma.Hit
		if cr.rule.Count != nil {
			if hit = counter.Add(cr.ID, agentID, ev, at, count); hit == nil {
				continue
			}
			summary, count = countSummary(cr.rule.Count, hit, summary), 1
		}
		if first == "" {
			first = cr.ID
		}
		detail := map[string]any{"event": storedFields(ev.Fields), "category": cr.Logsource}
		if ev.Op != "" {
			detail["op"] = ev.Op
		}
		if hit != nil {
			detail["counted"], detail["first"], detail["last"] = hit.Count, hit.First, hit.Last
			detail["count"] = cr.rule.Count.String()
			if len(hit.Rules) > 0 {
				detail["rules"] = hit.Rules
			}
			if len(hit.Endpoints) > 0 {
				detail["endpoints"], detail["endpoint_count"] = s.countedEndpoints(ctx, hit.Endpoints), len(hit.Endpoints)
			}
		}
		hits.rules = append(hits.rules, ruleHit{rule: cr.DetectionRule, event: ev.Kind, summary: summary, at: at, counted: hit, counter: counter,
			finding: store.RuleFinding{ID: idgen.New("rule-f-"), RuleID: cr.ID, AgentID: agentID, Context: safeTruncate(summary, 1000),
				Detail: detail, Count: int64(max(count, 1))}})
	}
	return first
}

// maxFieldStored cuts the values of an event when it is kept. A script block
// or command line can be far longer; rules see all of it.
const maxFieldStored = 4096

func storedFields(f map[string]string) map[string]string {
	out := make(map[string]string, len(f))
	for k, v := range f {
		// Postgres stores no NUL in JSON.
		out[strings.ReplaceAll(safeTruncate(k, 200), "\x00", " ")] = strings.ReplaceAll(safeTruncate(v, maxFieldStored), "\x00", " ")
	}
	return out
}

// countedEndpoint is one of the endpoints a rule counted.
type countedEndpoint struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
}

func (s *Server) countedEndpoints(ctx context.Context, ids []string) []countedEndpoint {
	const most = 200 // of those a finding lists; it says how many there were
	out := make([]countedEndpoint, 0, min(len(ids), most))
	for _, id := range ids[:min(len(ids), most)] {
		out = append(out, countedEndpoint{AgentID: id, Hostname: s.hostnameFor(ctx, id)})
	}
	return out
}

// notifyDetection raises the console notification and the integration
// event for a new finding.
func (s *Server) notifyDetection(ctx context.Context, r store.DetectionRule, agentID, host, body string, extra map[string]any) {
	severity := r.Severity
	if severity != "critical" && severity != "info" {
		severity = "warning"
	}
	what := "Sigma rule matched: "
	if r.Kind == store.RuleKindYARA {
		what = "YARA rule matched: "
	}
	detail := map[string]any{"rule_id": r.ID, "rule": r.Name, "rule_kind": r.Kind, "tags": r.Tags, "hostname": host}
	for k, v := range extra {
		detail[k] = v
	}
	s.notifyWithDetail(ctx, severity, "Threat Response", what+r.Name, body, "/hunt#findings", agentID, detail)
}

func processSigmaEvent(ev proto.ProcessEvent) sigma.Event {
	f := map[string]string{
		"Image": firstNonEmptyString(ev.Exe, ev.Name), "CommandLine": ev.Cmdline,
		"ParentImage": firstNonEmptyString(ev.ParentExe, ev.ParentName), "ParentCommandLine": ev.ParentCmdline,
		"User": ev.Username, "CurrentDirectory": ev.Cwd,
		"ProcessId": strconv.Itoa(int(ev.PID)),
	}
	if ev.PPID > 0 {
		f["ParentProcessId"] = strconv.Itoa(int(ev.PPID))
	}
	return sigma.Event{Kind: "process", Fields: f}
}

func fileSigmaEvent(ev proto.FileEvent) sigma.Event {
	return sigma.Event{Kind: "file", Op: ev.Op, Fields: map[string]string{"TargetFilename": ev.Path}}
}

// recorderSigmaEvent maps a recorder event's flattened fields (the ones
// Signals read) onto Sigma's names.
func recorderSigmaEvent(kind string, f map[string]string) (sigma.Event, bool) {
	ev := sigma.Event{Kind: kind, Fields: map[string]string{}}
	switch kind {
	case "network":
		ev.Op = f["network.direction"]
		ev.Fields["Image"], ev.Fields["User"], ev.Fields["Protocol"] = f["network.process"], f["network.user"], f["network.protocol"]
		ev.Fields["SourceIp"], ev.Fields["SourcePort"] = f["network.local_ip"], f["network.local_port"]
		ev.Fields["DestinationIp"], ev.Fields["DestinationPort"] = f["network.remote_ip"], f["network.remote_port"]
		ev.Fields["Initiated"] = strconv.FormatBool(f["network.direction"] == "connect")
	case "dns":
		ev.Fields["QueryName"], ev.Fields["QueryResults"], ev.Fields["Image"] = f["dns.query"], f["dns.answers"], f["dns.process"]
	case "registry":
		ev.Op = f["registry.op"]
		target := f["registry.key"]
		if v := f["registry.value"]; v != "" {
			target += `\` + v
		}
		ev.Fields["TargetObject"], ev.Fields["Details"] = target, f["registry.data"]
		ev.Fields["Image"], ev.Fields["User"] = f["registry.process"], f["registry.user"]
		ev.Fields["EventType"] = map[string]string{"set": "SetValue", "create": "CreateKey", "delete": "DeleteKey"}[ev.Op]
		if ev.Op == "delete" && f["registry.value"] != "" {
			ev.Fields["EventType"] = "DeleteValue"
		}
	default:
		return ev, false
	}
	return ev, true
}

// --- YARA on endpoints ------------------------------------------------------

const (
	yaraManualBudget   = 300
	yaraOnChangeBudget = 60
	yaraOnChangeFlush  = 30 * time.Second
	yaraOnChangeMax    = 200 // paths per endpoint per flush
	// yaraOnChangeQueue is how many of an endpoint's files wait, which is
	// five minutes of flushes.
	yaraOnChangeQueue = 2000
	// settingYaraOnChangeMark is the last file event whose file was given to
	// a scan on change; a server that starts goes on from there.
	settingYaraOnChangeMark = "yara.on_change_mark"
)

// yaraSpecs returns the enabled YARA rules, or the named ones, as the
// agent receives them.
func (s *Server) yaraSpecs(ctx context.Context, ids []string, onChangeOnly bool) ([]proto.YaraRuleSpec, error) {
	list, err := s.store.ListDetectionRules(ctx, store.RuleKindYARA)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []proto.YaraRuleSpec
	for _, r := range list {
		switch {
		case len(ids) > 0 && !want[r.ID]:
			continue
		case len(ids) == 0 && !r.Enabled:
			continue
		case onChangeOnly && !r.ScanOnChange:
			continue
		}
		out = append(out, proto.YaraRuleSpec{ID: r.ID, Name: r.Name, Source: r.Source})
		delete(want, r.ID)
	}
	if len(want) > 0 {
		missing := make([]string, 0, len(want))
		for id := range want {
			missing = append(missing, id)
		}
		sort.Strings(missing)
		return nil, httpError{400, "no such YARA rule: " + strings.Join(missing, ", ")}
	}
	return out, nil
}

// dispatchYaraScan records a scan and sends it. It returns the scan as
// recorded, with the agent's immediate answer in its status. note is what the
// caller has left out.
func (s *Server) dispatchYaraScan(ctx context.Context, agentID, requestedBy, scheduleID, note string, job proto.YaraScanJob) store.YaraScan {
	asked := job
	leftOut, fitErr := s.fitYaraJob(ctx, agentID, &job)
	refused := ""
	switch {
	case fitErr != nil:
		refused = fitErr.Error()
	case leftOut != "" && job.Memory == nil && (len(job.Rules) == 0 || len(job.Paths) == 0):
		refused, leftOut, job = leftOut, "", asked
	}
	leftOut = strings.TrimSpace(note + " " + leftOut)
	ids := make([]string, 0, len(job.Rules))
	for _, r := range job.Rules {
		ids = append(ids, r.ID)
	}
	sc := store.YaraScan{ID: job.ScanID, AgentID: agentID, Paths: job.Paths, RuleIDs: ids, Origin: job.Origin,
		RequestedBy: requestedBy, Status: "dispatched", RequestedAt: time.Now().UTC(), ScheduleID: scheduleID, LeftOut: leftOut}
	if job.Memory != nil {
		sc.Memory, sc.Processes = true, job.Memory.Processes
	}
	if refused != "" {
		sc.Status, sc.Error = "failed", refused
	}
	if err := s.store.CreateYaraScan(ctx, sc); err != nil {
		s.logger.Warn("record yara scan", "agent_id", agentID, "error", err)
	}
	if refused != "" {
		return sc
	}
	res, err := s.sendAgentCommand(ctx, agentID, proto.AgentCommand{Cmd: "yara_scan", Yara: &job})
	switch {
	case err != nil:
		sc.Error = "the endpoint did not answer: " + noReplyReason(err)
		// One that may have arrived stays open: the endpoint may be scanning,
		// and a closed scan could not be cancelled and would not stop its
		// schedule from starting another. A report or FailLostYaraScans ends it.
		if !mayHaveArrived(err) {
			sc.Status = "failed"
		}
	case !res.OK:
		sc.Status, sc.Error = "failed", res.Error
		if strings.Contains(res.Error, "unknown command") {
			sc.Error = "this agent predates YARA scanning; update it (" + res.Error + ")"
		}
	case strings.HasPrefix(res.Output, "scan queued"):
		sc.Status = "queued"
	}
	if sc.Status != "dispatched" || sc.Error != "" {
		_ = s.store.SetYaraScanStatus(ctx, sc.ID, sc.Status, sc.Error)
	}
	return sc
}

// recordYaraReport is the consumer's half: a report published by an agent
// as a "yara" snapshot.
func (s *Server) recordYaraReport(ctx context.Context, snap proto.SensorSnapshot) error {
	var rep proto.YaraScanReport
	if err := json.Unmarshal(snap.Data, &rep); err != nil {
		return fmt.Errorf("malformed yara report: %w", err)
	}
	if rep.AgentID == "" {
		rep.AgentID = snap.AgentID
	}
	if rep.AgentID != snap.AgentID {
		s.logger.Warn("discarding a yara report that names another endpoint", "agent_id", snap.AgentID, "claimed", rep.AgentID)
		return errDiscard
	}
	status := "finished"
	switch {
	case rep.Error != "":
		status = "failed"
	case rep.Cancelled:
		status = "cancelled"
	}
	known, err := s.store.FinishYaraScan(ctx, rep.AgentID, store.YaraScan{ID: rep.ScanID, Status: status,
		FilesScanned: rep.FilesScanned, FilesSkipped: rep.FilesSkipped, BytesScanned: rep.BytesScanned,
		Matches: len(rep.Matches) + len(rep.ProcessMatches), Truncated: rep.Truncated, Error: safeTruncate(rep.Error, 1000),
		ProcessesScanned: rep.ProcessesScanned, ProcessesPartial: rep.ProcessesPartial, ProcessesSkipped: skippedProcesses(rep.ProcessesSkipped),
		NotEvaluated: notEvaluatedRules(rep.NotEvaluated)})
	if err != nil {
		return err
	}
	if !known {
		// Not a scan this server asked this endpoint for: never turned
		// into findings, so a forged report cannot raise alerts.
		s.logger.Warn("discarding yara report for an unknown scan", "agent_id", rep.AgentID, "scan", rep.ScanID)
		return nil
	}
	sc, err := s.store.GetYaraScan(ctx, rep.ScanID)
	if err != nil {
		return err
	}
	asked := map[string]bool{}
	if sc != nil {
		for _, id := range sc.RuleIDs {
			asked[id] = true
		}
	}
	host := ""
	// A finding that could not be written has the whole report delivered again.
	// Those that were are not counted or announced twice.
	var failed []error
	for _, m := range rep.Matches {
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
		strs := make([]map[string]any, 0, len(m.Strings))
		for _, st := range m.Strings {
			strs = append(strs, map[string]any{"id": st.ID, "offset": st.Offset, "length": st.Length, "data": safeTruncate(st.Data, 300)})
		}
		path := safeTruncate(m.Path, 2000)
		isNew, err := s.store.RecordRuleFinding(ctx, store.RuleFinding{
			ID: idgen.New("rule-f-"), RuleID: rule.ID, AgentID: rep.AgentID,
			MatchedValue: path + "#" + m.SHA256,
			Context:      "file " + path + " matched",
			Detail: map[string]any{"path": path, "sha256": m.SHA256, "size": m.Size, "strings": strs,
				"scan_id": rep.ScanID, "origin": rep.Origin},
		})
		if err != nil {
			failed = append(failed, fmt.Errorf("record yara finding of %q: %w", rule.Name, err))
			continue
		}
		if isNew {
			if host == "" {
				host = s.hostnameFor(ctx, rep.AgentID)
			}
			s.logger.Warn("yara rule matched", "rule", rule.Name, "host", host, "path", path, "sha256", m.SHA256)
			s.notifyDetection(ctx, *rule, rep.AgentID, host, fmt.Sprintf("%s on %s (sha256 %s)", path, host, m.SHA256),
				map[string]any{"path": path, "sha256": m.SHA256, "scan_id": rep.ScanID})
			s.findingRaised(ctx, detectionFinding{Kind: "yara", RuleID: rule.ID, Name: rule.Name, Severity: rule.Severity,
				AgentID: rep.AgentID, Value: path + "#" + m.SHA256})
		}
	}
	if sc != nil && sc.Memory {
		failed = append(failed, s.recordProcessMatches(ctx, rep, asked))
	}
	if err := errors.Join(failed...); err != nil {
		return err
	}
	s.logger.Info("yara report", "agent_id", rep.AgentID, "scan", rep.ScanID, "status", status,
		"files_scanned", rep.FilesScanned, "processes_scanned", rep.ProcessesScanned,
		"matches", len(rep.Matches)+len(rep.ProcessMatches), "not_evaluated", len(rep.NotEvaluated))
	return nil
}

// queueYaraOnChange remembers files integrity monitoring saw written, for
// the next on-change scan of that endpoint. Nothing is queued unless some
// enabled YARA rule asks for it.
func (s *Server) queueYaraOnChange(ctx context.Context, agentID string, events []proto.FileEvent) {
	s.loadDetectionRules(ctx, false)
	s.detect.mu.RLock()
	on := s.detect.onSave
	s.detect.mu.RUnlock()
	if !on {
		return
	}
	var paths []string
	for _, ev := range events {
		if ev.Op == "create" || ev.Op == "write" {
			paths = append(paths, ev.Path)
		}
	}
	s.detect.queueChanged(agentID, paths, 0)
}

func (c *detectCache) queueChanged(agentID string, paths []string, dropped int) {
	if len(paths) == 0 && dropped == 0 {
		return
	}
	c.changeMu.Lock()
	defer c.changeMu.Unlock()
	if c.changes == nil {
		c.changes = map[string]*changedFiles{}
	}
	q := c.changes[agentID]
	if q == nil {
		q = &changedFiles{has: map[string]bool{}}
		c.changes[agentID] = q
	}
	q.dropped += dropped
	for _, p := range paths {
		switch {
		case q.has[p]:
		case len(q.paths) >= yaraOnChangeQueue:
			q.dropped++
		default:
			q.has[p] = true
			q.paths = append(q.paths, p)
		}
	}
}

// resumeYaraOnChange queues the files that were waiting when the server
// stopped. Their events are in the database.
func (s *Server) resumeYaraOnChange(ctx context.Context) {
	raw, err := s.store.GetSetting(ctx, settingYaraOnChangeMark)
	mark, perr := strconv.ParseInt(raw, 10, 64)
	if err == nil && (raw == "" || perr != nil) {
		return // no scan on change so far
	}
	var files []store.ChangedFile
	if err == nil {
		files, err = s.store.FilesChangedAfter(ctx, mark)
	}
	if err != nil {
		s.logger.Warn("files waiting for a YARA scan on change could not be read", "error", err)
		return
	}
	for _, f := range files {
		s.queueYaraOnChange(ctx, f.AgentID, []proto.FileEvent{{Path: f.Path, Op: "write"}})
	}
}

// yaraOnChangeLoop sends the queued paths as one scan per endpoint every
// half minute, so a package install writing two hundred files is one scan,
// not two hundred.
func (s *Server) yaraOnChangeLoop(ctx context.Context) {
	t := time.NewTicker(yaraOnChangeFlush)
	defer t.Stop()
	prune := time.NewTicker(6 * time.Hour)
	defer prune.Stop()
	s.resumeYaraOnChange(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-prune.C:
			_ = s.store.PruneYaraScans(ctx, 30*24*time.Hour)
		case <-t.C:
			s.flushYaraOnChange(ctx)
		}
	}
}

func (s *Server) flushYaraOnChange(ctx context.Context) {
	s.loadDetectionRules(ctx, false)
	c := &s.detect
	c.mu.RLock()
	on := c.onSave
	c.mu.RUnlock()
	c.changeMu.Lock()
	some := len(c.changes) > 0
	c.changeMu.Unlock()
	if !on && !some {
		return
	}
	// Read before the files are taken: an event up to here has its file in
	// this flush, or in the next one if it is being recorded just now.
	last, err := s.store.LastFileEventID(ctx)
	var specs []proto.YaraRuleSpec
	if err == nil && some {
		specs, err = s.yaraSpecs(ctx, nil, true)
	}
	if err != nil {
		s.logger.Warn("scan of changed files put off", "error", err)
		return
	}
	var pending map[string]*changedFiles
	if some {
		c.changeMu.Lock()
		pending, c.changes = c.changes, nil
		c.changeMu.Unlock()
		if len(specs) == 0 {
			return
		}
	}
	names := make([]string, 0, len(specs))
	for _, r := range specs {
		names = append(names, r.Name)
	}
	waiting := false
	for agentID, q := range pending {
		paths := q.paths[:min(len(q.paths), yaraOnChangeMax)]
		if rest := q.paths[len(paths):]; len(rest) > 0 {
			waiting = true
			c.queueChanged(agentID, rest, 0)
		}
		sort.Strings(paths)
		job := proto.YaraScanJob{ScanID: idgen.New("yscan-"), Rules: specs, Paths: paths, Origin: proto.YaraOriginFileChange,
			// One more, as an agent calls a scan that reaches its limit partial.
			MaxFiles: yaraOnChangeMax + 1, TimeBudgetSeconds: yaraOnChangeBudget}
		note := ""
		if q.dropped > 0 {
			note = fmt.Sprintf("%d changed files were not scanned: more changed than %d can wait for.", q.dropped, yaraOnChangeQueue)
		}
		sc := s.dispatchYaraScan(ctx, agentID, "integrity monitoring ("+strings.Join(names, ", ")+")", "", note, job)
		if sc.Status == "failed" {
			s.logger.Warn("on-change yara scan not started", "agent_id", agentID, "error", sc.Error)
		}
	}
	if waiting {
		return
	}
	if c.seen > c.marked {
		if err := s.store.SetSetting(ctx, settingYaraOnChangeMark, strconv.FormatInt(c.seen, 10), "system"); err == nil {
			c.marked = c.seen
		}
	}
	c.seen = last
}
