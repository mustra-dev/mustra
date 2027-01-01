package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Connect: get mustra's data out, into whatever already runs alongside it.
//
// The design decision worth stating is that this exports *answers*, not
// tables. A destination receives the result of a question, a deployment
// history, or a findings list — the same thing the console shows — rather
// than a dump of rows that a consumer would then have to re-derive meaning
// from. That keeps one definition of "what is true" and makes an export
// reproducible: you can always ask the same question in the UI and get
// what the SIEM got.
//
// History sources carry an incremental cursor, so a run exports what is
// new rather than resending everything and making the consumer dedupe.

type exportSource string

const (
	sourceQuestion    exportSource = "question"
	sourceDeployments exportSource = "deployments"
	sourceFindings    exportSource = "findings"
	sourceHistory     exportSource = "question_history"
	sourceEndpoints   exportSource = "endpoints"
	sourceDiscover    exportSource = "discover"
	// Added for Reports, and available to Connect for the same reason
	// every other source is: a report and an export are the same question
	// asked with a different delivery.
	sourceCompliance exportSource = "compliance"
	sourceEnforce    exportSource = "enforce"
	sourcePatches    exportSource = "patches"
	sourcePlaybooks  exportSource = "playbooks"
	sourceComponents exportSource = "components"
)

// What an export may be saved with: exactly what runExport, formatRows and
// deliver handle, so a saved export cannot fail every run by construction.
var (
	exportSources = map[exportSource]bool{sourceQuestion: true, sourceDeployments: true, sourceFindings: true,
		sourceHistory: true, sourceEndpoints: true, sourceCompliance: true, sourceEnforce: true,
		sourcePatches: true, sourcePlaybooks: true, sourceComponents: true}
	exportFormats      = map[string]bool{"json": true, "ndjson": true, "csv": true, "cef": true, "syslog": true}
	exportDestinations = map[string]bool{"webhook": true, "file": true, "syslog": true, destinationCMDB: true}
)

// findingRows is the findings source, the worst first: a report shows its
// first rows, and they have to be the ones somebody should read. A finding the
// distribution says needs no action stays out, as on the Risk page: a report's
// count has to agree with the page it is about.
func findingRows(vulns []store.AgentVulnRow, intel map[string]store.ExploitIntel) []map[string]any {
	rows := make([]map[string]any, 0, len(vulns))
	for _, v := range vulns {
		if v.Suppressed {
			continue
		}
		x, _ := vulnIntel(v, intel)
		rows = append(rows, map[string]any{
			"agent_id": v.AgentID, "hostname": v.Hostname, "vuln_id": v.VulnID,
			"package": v.PackageName, "version": v.PackageVersion,
			"severity": firstNonEmpty(v.Severity, "unknown"), "summary": v.Summary, "fixed_version": v.FixedVersion,
			"kev": x.KEV, "ransomware": x.Ransomware, "epss": x.EPSS,
		})
	}
	sevRank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a["kev"] != b["kev"] {
			return a["kev"].(bool)
		}
		if ra, rb := sevRank[a["severity"].(string)], sevRank[b["severity"].(string)]; ra != rb {
			return ra > rb
		}
		return a["epss"].(float64) > b["epss"].(float64)
	})
	return rows
}

// questionRows answers a saved question, one row for each of its answers; of
// the endpoints that are in every one of within, when there are any.
func (s *Server) questionRows(ctx context.Context, questionID string, within []map[string]bool) ([]map[string]any, error) {
	if questionID == "" {
		return nil, fmt.Errorf("this export needs a saved query to run")
	}
	saved, err := s.store.GetSavedQuestion(ctx, questionID)
	if err != nil || saved == nil {
		return nil, fmt.Errorf("saved query not found")
	}
	var where []groups.Rule
	_ = json.Unmarshal(saved.Where, &where)
	devices, err := s.devicesForQuestion(ctx, saved.Get, where, saved.RecordSensor)
	if err != nil {
		return nil, err
	}
	devices = slices.DeleteFunc(devices, func(d groups.Device) bool {
		return slices.ContainsFunc(within, func(members map[string]bool) bool { return !members[d.AgentID] })
	})
	result := answerQuestion(devices, questionRequest{
		Get: saved.Get, Where: where, MatchAll: saved.MatchAll, Text: saved.Name, RecordSensor: saved.RecordSensor,
	})
	rows := make([]map[string]any, 0, len(result.Rows))
	for _, r := range result.Rows {
		row := map[string]any{"count": r.Count}
		if r.Hostname != "" {
			row["hostname"] = r.Hostname
		}
		for i, field := range result.Get {
			if i < len(r.Values) {
				row[field] = r.Values[i]
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// runExport produces the rows for one source. Every source answers as
// []map[string]any so formatting is source-agnostic. The cursor is nil for
// a source that sends its whole state every time.
func (s *Server) runExport(ctx context.Context, cfg store.ExportConfig) ([]map[string]any, *exportCursor, error) {
	switch exportSource(cfg.Source) {
	case sourceQuestion:
		rows, err := s.questionRows(ctx, cfg.SavedQuestionID, nil)
		return rows, nil, err

	case sourceDeployments:
		cursor := newExportCursor(cfg.Cursor, cfg.CursorSeen)
		runs, err := s.store.ListPatchJobRunsSince(ctx, cursor.from(), maxHistoryRows)
		if err != nil {
			return nil, nil, err
		}
		runs = slices.DeleteFunc(runs, func(r store.PatchJobRun) bool { return !cursor.take(r.ID, r.StartedAt) })
		for id := range cfg.OpenRuns {
			run, err := s.store.GetPatchJobRun(ctx, id)
			if err != nil {
				return nil, nil, err
			}
			if run != nil {
				runs = append(runs, *run)
			}
		}
		ids := make([]string, 0, len(runs))
		for _, r := range runs {
			ids = append(ids, r.ID)
		}
		counts, err := s.store.RunOutcomeCounts(ctx, ids)
		if err != nil {
			return nil, nil, err
		}
		staged, err := s.store.OpenSoftwareRolloutRuns(ctx, ids)
		if err != nil {
			return nil, nil, err
		}
		rows := []map[string]any{}
		for _, run := range runs {
			status := stagedRunStatus(deploymentStatus(run, counts[run.ID]), staged[run.ID])
			if !cursor.report(run.ID, run.StartedAt, status, cfg.OpenRuns) {
				continue
			}
			rows = append(rows, map[string]any{
				"id": run.ID, "what": run.ScheduleName, "target": run.TargetDesc,
				"devices": run.AgentCount, "by": run.TriggeredBy,
				"started_at": run.StartedAt.UTC().Format(time.RFC3339Nano),
				"status":     status,
				"outcomes":   counts[run.ID],
			})
		}
		return rows, cursor, nil

	case sourceHistory:
		cursor := newExportCursor(cfg.Cursor, cfg.CursorSeen)
		history, err := s.store.ListQuestionHistorySince(ctx, cursor.from(), maxHistoryRows)
		if err != nil {
			return nil, nil, err
		}
		rows := []map[string]any{}
		for _, h := range history {
			if !cursor.take(h.ID, h.AskedAt) {
				continue
			}
			rows = append(rows, map[string]any{
				"id": h.ID, "question": h.Text, "asked_by": h.AskedBy,
				"asked_at": h.AskedAt.UTC().Format(time.RFC3339Nano), "matched": h.Matched, "total": h.Total,
			})
		}
		return rows, cursor, nil

	case sourceEndpoints:
		agents, err := s.store.ListAgents(ctx, s.staleAfter())
		if err != nil {
			return nil, nil, err
		}
		// Operator-maintained attributes ride along as columns, which is
		// what makes a summary report grouped by "owner" or "cost centre"
		// possible without a second source.
		attrs, err := s.store.AttributeValuesByAgent(ctx)
		if err != nil {
			return nil, nil, err
		}
		rows := make([]map[string]any, 0, len(agents))
		for _, a := range agents {
			row := map[string]any{
				"agent_id": a.AgentID, "hostname": a.Hostname, "os": a.OS, "arch": a.Arch,
				"platform": a.Platform, "platform_version": a.PlatformVersion,
				"agent_version": a.AgentVersion, "site": a.Site, "online": a.Online,
				"ips": strings.Join(a.IPs, " "),
				// Retention, so a report can separate the fleet from what is
				// merely remembered, and group by either.
				"managed": a.Managed, "last_seen": lastSeen(a), "retired_at": retiredAt(a),
			}
			for name, value := range attrs[a.AgentID] {
				row["attr_"+name] = value
			}
			rows = append(rows, row)
		}
		return rows, nil, nil

	case sourceFindings:
		vulns, err := s.findings(ctx)
		if err != nil {
			return nil, nil, err
		}
		return findingRows(vulns, s.intelForRows(ctx, vulns)), nil, nil

	case sourceCompliance:
		results, err := s.store.ListComplianceResults(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.exceptResults(ctx, results); err != nil {
			return nil, nil, err
		}
		rows := make([]map[string]any, 0, len(results))
		for _, c := range results {
			rows = append(rows, map[string]any{
				"agent_id": c.AgentID, "hostname": c.Hostname, "policy_id": c.PolicyID,
				"check_id": c.CheckID, "title": c.Title, "severity": c.Severity,
				"state": c.State, "detail": c.Detail,
				"checked_at": c.CheckedAt.UTC().Format(time.RFC3339),
			})
		}
		return rows, nil, nil

	case sourceEnforce:
		results, err := s.store.ListEnforceResults(ctx, "")
		if err != nil {
			return nil, nil, err
		}
		rows := make([]map[string]any, 0, len(results))
		for _, e := range results {
			rows = append(rows, map[string]any{
				"agent_id": e.AgentID, "hostname": e.Hostname, "policy_id": e.PolicyID,
				"setting": e.Name, "severity": e.Severity, "state": e.State,
				"detail": e.Detail, "consecutive_failures": e.ConsecutiveFailures,
				"remediation_count": e.RemediationCount,
				"checked_at":        e.CheckedAt.UTC().Format(time.RFC3339),
			})
		}
		return rows, nil, nil

	case sourcePatches:
		// From the cached patches sensor rather than a live sweep: a report
		// must not wake thirty-nine machines every morning to build itself.
		snapshots, err := s.patchSnapshots.list(ctx, s.store, s.logger, proto.SensorPatches)
		if err != nil {
			return nil, nil, err
		}
		gone, err := s.store.GoneAgents(ctx)
		if err != nil {
			return nil, nil, err
		}
		rows := []map[string]any{}
		for _, snap := range snapshots {
			if gone[snap.AgentID] {
				continue
			}
			for _, p := range snap.Value {
				rows = append(rows, map[string]any{
					"agent_id": snap.AgentID, "hostname": snap.Hostname,
					"patch": p.Name, "installed": p.CurrentVersion,
					"available": p.NewVersion, "severity": p.Severity,
					"collected_at": snap.CollectedAt.UTC().Format(time.RFC3339),
				})
			}
		}
		return rows, nil, nil

	case sourcePlaybooks:
		cursor := newExportCursor(cfg.Cursor, cfg.CursorSeen)
		runs, err := s.store.ListPlaybookRunsSince(ctx, cursor.from(), maxHistoryRows)
		if err != nil {
			return nil, nil, err
		}
		runs = slices.DeleteFunc(runs, func(r store.PlaybookRun) bool { return !cursor.take(r.ID, r.StartedAt) })
		for id := range cfg.OpenRuns {
			run, err := s.store.GetPlaybookRun(ctx, id)
			if err != nil {
				return nil, nil, err
			}
			if run != nil {
				runs = append(runs, *run)
			}
		}
		rows := make([]map[string]any, 0, len(runs))
		for _, run := range runs {
			if !cursor.report(run.ID, run.StartedAt, run.Status, cfg.OpenRuns) {
				continue
			}
			rows = append(rows, map[string]any{
				"id": run.ID, "playbook": run.Name, "target": run.TargetDesc,
				"endpoints": run.AgentCount, "status": run.Status,
				"by": run.TriggeredBy, "started_at": run.StartedAt.UTC().Format(time.RFC3339Nano),
			})
		}
		return rows, cursor, nil

	case sourceComponents:
		// One row per component version, not per place it is installed in:
		// the fleet's places run to millions.
		found, err := s.store.SearchSBOMComponents(ctx, store.SBOMSearch{Limit: maxComponentRows})
		if err != nil {
			return nil, nil, err
		}
		if len(found) == maxComponentRows {
			// Cutting it off would answer "do we have it" with a wrong no.
			return nil, nil, fmt.Errorf("the fleet has over %d software components, too many for one list; ask a saved query about the ones you need", maxComponentRows-1)
		}
		rows := make([]map[string]any, 0, len(found))
		for _, c := range found {
			rows = append(rows, map[string]any{
				"name": c.Name, "version": c.Version, "ecosystem": c.Ecosystem, "license": c.License, "purl": c.PURL,
				"endpoints": c.Endpoints, "places": c.Places,
				"vulnerabilities": c.Vulns,
			})
		}
		return rows, nil, nil

	default:
		return nil, nil, fmt.Errorf("unknown export source %q", cfg.Source)
	}
}

// maxHistoryRows bounds one read of a history source. An export that has more
// to send since its last run sends the oldest, and the rest the next time.
const maxHistoryRows = 10_000

// maxComponentRows bounds the components source; reaching it is an error.
const maxComponentRows = 200_001

// exportCursorOverlap is how far behind its newest row a cursor still
// looks for rows it has not sent. A row's start is stamped when its insert
// begins but the row is visible only once that commits, so one that
// started at, or just before, the newest row sent can appear afterwards.
const exportCursorOverlap = time.Minute

// exportCursor is a history source's incremental cursor: the start of
// the newest row an export has sent, stored as RFC 3339 with nanoseconds,
// and the IDs of the rows sent within exportCursorOverlap of it.
// It is compared as a time, never as a string: RFC3339Nano drops trailing
// zeros, so "…14.5Z" sorts before "…14Z" and a row started later in the
// cursor's second would never be sent.
type exportCursor struct {
	since  time.Time // zero when the export has never run
	newest time.Time
	sent   map[string]bool // nil for a cursor stored before IDs were kept
	rows   map[string]time.Time
	// open is the runs sent, now or before, that had not ended, with the
	// status that was sent.
	open map[string]string
}

// openRunStatuses are the statuses a deployment or playbook run moves on from.
// A stalled one can still end: its endpoint may only have been off.
var openRunStatuses = map[string]bool{"running": true, "downloading": true, "installing": true, "verifying": true, "waiting": true,
	"halted": true, "pending restart": true, "awaiting_approval": true, "stalled": true}

// openRunWindow is how long after its start a run's end is waited for.
const openRunWindow = 30 * 24 * time.Hour

// report says whether to send a run that is new, or that was sent before it had
// ended (sent holds the status it had then). The latter is sent once more when
// it has ended or stalled, not for each stage in between.
func (c *exportCursor) report(id string, started time.Time, status string, sent map[string]string) bool {
	before, again := sent[id]
	send := !again || status != before && (!openRunStatuses[status] || status == "stalled")
	if openRunStatuses[status] && time.Since(started) < openRunWindow {
		if send {
			before = status
		}
		c.open[id] = before
	}
	return send
}

// newExportCursor reads a stored cursor. One that does not parse (only a
// hand-edited row could hold one) counts as none: resending rows is
// better than never sending them.
func newExportCursor(stored string, seen []string) *exportCursor {
	since, _ := time.Parse(time.RFC3339Nano, stored)
	c := &exportCursor{since: since, newest: since, rows: map[string]time.Time{}, open: map[string]string{}}
	if len(seen) > 0 {
		c.sent = make(map[string]bool, len(seen))
		for _, id := range seen {
			c.sent[id] = true
		}
	}
	return c
}

// from is where to read from: everything take could still accept is at or
// after it. Zero for an export that has never run, and for a report.
func (c *exportCursor) from() time.Time {
	if c.since.IsZero() {
		return c.since
	}
	return c.since.Add(-exportCursorOverlap)
}

// take reports whether the row is new since the stored cursor, and
// advances the cursor to the newest such row. A row behind the cursor is
// new only when it is recent enough that its ID would have been kept.
func (c *exportCursor) take(id string, t time.Time) bool {
	c.rows[id] = t
	if !c.since.IsZero() && !t.After(c.since) {
		return c.sent != nil && !c.sent[id] && !t.Before(c.since.Add(-exportCursorOverlap))
	}
	if t.After(c.newest) {
		c.newest = t
	}
	return true
}

// String is the cursor to store after the run, "" (keep what is stored)
// when there is none.
func (c *exportCursor) String() string {
	if c == nil || c.newest.IsZero() {
		return ""
	}
	return c.newest.UTC().Format(time.RFC3339Nano)
}

// seen is the IDs to store beside the cursor: every row now sent that a
// later run would still look at again.
func (c *exportCursor) seen() []string {
	ids := []string{}
	for id, t := range c.rows {
		if !t.Before(c.newest.Add(-exportCursorOverlap)) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// ---- formats ----

func formatRows(format string, rows []map[string]any, cfg store.ExportConfig) ([]byte, string, error) {
	switch format {
	case "json":
		body, err := json.MarshalIndent(rows, "", "  ")
		return body, "application/json", err

	case "ndjson":
		// One object per line: what Loki, Vector and most log shippers
		// actually want, and streamable rather than requiring the whole
		// array to be parsed at once.
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, row := range rows {
			if err := enc.Encode(row); err != nil {
				return nil, "", err
			}
		}
		return buf.Bytes(), "application/x-ndjson", nil

	case "csv":
		var buf bytes.Buffer
		wr := newSafeCSVWriter(&buf)
		cols := columnsOf(rows)
		if err := wr.Write(cols); err != nil {
			return nil, "", err
		}
		for _, row := range rows {
			rec := make([]string, len(cols))
			for i, c := range cols {
				rec[i] = stringify(row[c])
			}
			if err := wr.Write(rec); err != nil {
				return nil, "", err
			}
		}
		wr.Flush()
		return buf.Bytes(), "text/csv", wr.Error()

	case "cef":
		var buf bytes.Buffer
		for _, row := range rows {
			buf.WriteString(cefLine(cfg.Source, row))
			buf.WriteString("\n")
		}
		return buf.Bytes(), "text/plain", nil

	case "syslog":
		var buf bytes.Buffer
		host, _ := os.Hostname()
		for _, row := range rows {
			payload, _ := json.Marshal(row)
			// RFC 5424: <priority>version timestamp host app procid msgid sd msg
			fmt.Fprintf(&buf, "<134>1 %s %s mustra - %s - %s\n",
				time.Now().UTC().Format(time.RFC3339), host, cfg.Source, payload)
		}
		return buf.Bytes(), "text/plain", nil

	default:
		return nil, "", fmt.Errorf("unknown format %q", format)
	}
}

// columnsOf derives a stable column set across heterogeneous rows. Sorted
// rather than map-order so a CSV's columns don't move between runs, which
// would break every downstream consumer that assumes position.
func columnsOf(rows []map[string]any) []string {
	seen := map[string]bool{}
	var cols []string
	for _, row := range rows {
		for k := range row {
			if !seen[k] {
				seen[k] = true
				cols = append(cols, k)
			}
		}
	}
	sort.Strings(cols)
	return cols
}

func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return strings.Trim(string(b), `"`)
	}
}

// cefLine renders one row as ArcSight CEF, which is what most SIEMs ingest
// without a custom parser.
func cefLine(source string, row map[string]any) string {
	esc := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, "|", `\|`)
		s = strings.ReplaceAll(s, "=", `\=`)
		// An event is one line; a check's detail is often several.
		return strings.NewReplacer("\r\n", `\n`, "\n", `\n`, "\r", `\n`).Replace(s)
	}
	var ext strings.Builder
	for _, k := range columnsOf([]map[string]any{row}) {
		fmt.Fprintf(&ext, "%s=%s ", esc(k), esc(stringify(row[k])))
	}
	return fmt.Sprintf("CEF:0|mustra|mustra|1.0|%s|%s|3|%s",
		esc(source), esc(source), strings.TrimSpace(ext.String()))
}

// ---- destinations ----

func (s *Server) deliver(ctx context.Context, cfg store.ExportConfig, body []byte, contentType string) error {
	switch cfg.Destination {
	case "webhook":
		return s.deliverWebhook(ctx, cfg, body, contentType)
	case "file":
		return deliverFile(cfg, body)
	case "syslog":
		return deliverSyslog(ctx, cfg, body, s.webhookAllowedHosts(ctx))
	default:
		return fmt.Errorf("unknown destination %q", cfg.Destination)
	}
}

func (s *Server) deliverWebhook(ctx context.Context, cfg store.ExportConfig, body []byte, contentType string) error {
	// Discord (and Slack) want a JSON object with a message field, not a
	// bare array — so a plain webhook URL pointed at either works without
	// the operator having to build a shim.
	if cfg.WebhookStyle != "discord" && cfg.WebhookStyle != "slack" {
		return s.postWebhook(ctx, cfg, body, contentType)
	}
	field := "content"
	if cfg.WebhookStyle == "slack" {
		field = "text"
	}
	for _, text := range chatMessages(string(body)) {
		wrapped, err := json.Marshal(map[string]string{field: text})
		if err != nil {
			return err
		}
		if err := s.postWebhook(ctx, cfg, wrapped, "application/json"); err != nil {
			return err
		}
	}
	return nil
}

const (
	// chatMessageMax is the text of one chat message: Discord takes 2,000
	// characters, with the fence and the note below.
	chatMessageMax = 1800
	// chatMessagesMax bounds the messages of one delivery. Discord refuses a
	// sixth within two seconds, and nobody reads that many.
	chatMessagesMax = 5
)

// chatMessages is a delivery as chat messages, broken between lines where it
// can be. An incremental export does not send a row again, so what does not
// fit in one message goes in the next, and what does not fit at all is said.
func chatMessages(body string) []string {
	// Invalid UTF-8 does not error in the JSON envelope: it is silently
	// replaced there. Replaced here, a cut is the only place left to mind.
	rest := strings.ToValidUTF8(strings.TrimRight(body, "\n"), "\uFFFD")
	var out []string
	for first := true; first || rest != ""; first = false {
		part := rest
		if len(part) > chatMessageMax {
			part = strings.ToValidUTF8(part[:chatMessageMax], "")
			if i := strings.LastIndexByte(part, '\n'); i > 0 {
				part = part[:i]
			}
		}
		rest = strings.TrimPrefix(rest[len(part):], "\n")
		note := ""
		if len(out) == chatMessagesMax-1 && rest != "" {
			note = fmt.Sprintf("\nCut here: %d more lines are too many for a chat.", strings.Count(rest, "\n")+1)
			rest = ""
		}
		out = append(out, "```\n"+part+"\n```"+note)
	}
	return out
}

func (s *Server) postWebhook(ctx context.Context, cfg store.ExportConfig, payload []byte, ct string) error {
	client, allowed := s.webhookClient(ctx)
	if err := checkWebhookURL(cfg.Target, allowed); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Target, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ct)
	// Discord rejects the default Go user agent outright.
	req.Header.Set("User-Agent", "mustra-connect/1.0")
	headers, err := s.exportHeaders(cfg)
	if err != nil {
		return fmt.Errorf("the export's headers could not be opened: %w", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return hostOnlyError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s returned %s", req.URL.Host, resp.Status)
	}
	return nil
}

func deliverFile(cfg store.ExportConfig, body []byte) error {
	return deliverFileAs(cfg, body, "out")
}

// emptyExportFile writes the export's document with no rows in it. A CSV has
// no header line either, as its columns are those of the rows.
func emptyExportFile(cfg store.ExportConfig) error {
	var body []byte
	if cfg.Format == "json" {
		body = []byte("[]")
	}
	return deliverFile(cfg, body)
}

// namesFile reports whether a file target is a file of its own rather than a
// directory to put one in.
func namesFile(target string) bool {
	target = strings.TrimSpace(target)
	path := filepath.Clean(target)
	return !strings.HasSuffix(target, "/") && path != "." && path != exportDir() && filepath.Ext(path) != ""
}

// deliverFileAs writes to a directory or an exact path. The extension only
// applies to the generated name: a report is an HTML document and calling
// it .out would make it something nobody double-clicks.
//
// Files land only under the export directory (MUSTRA_EXPORT_DIR, default
// /var/lib/mustra/output): the server runs as root in its container, and
// "write a file wherever settings.manage says" was a way to overwrite
// anything — the CA, the agent builds, a cron entry. The write goes
// through os.Root, so a symlink inside the directory cannot lead out of it
// either. A path that names the directory itself (absolute) is accepted
// for compatibility with existing exports.
func deliverFileAs(cfg store.ExportConfig, body []byte, ext string) error {
	path := strings.TrimSpace(cfg.Target)
	if path == "" {
		return fmt.Errorf("a file destination needs a path")
	}
	base := exportDir()
	rel := path
	if filepath.IsAbs(path) {
		r, err := filepath.Rel(base, filepath.Clean(path))
		if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			return fmt.Errorf("file exports are written under %s; %s is outside it", base, path)
		}
		rel = r
		if strings.HasSuffix(path, "/") {
			rel += "/"
		}
	}
	// A timestamped name unless the operator asked for a fixed one, so
	// successive runs don't silently overwrite each other's output.
	named := namesFile(path)
	if !named {
		rel = filepath.Join(rel, fmt.Sprintf("mustra-%s-%s.%s",
			cfg.Source, time.Now().UTC().Format("20060102T150405Z"), ext))
	}
	rel = filepath.Clean(rel)
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("file exports are written under %s", base)
	}
	if err := os.MkdirAll(base, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer root.Close()
	if dir := filepath.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	switch {
	case !named:
		return writeNewFile(root, rel, body)
	case cfg.Cursor != "":
		// Only what is new since the last run: the file holds the rest.
		return appendRows(root, rel, cfg.Format, body)
	}
	return root.WriteFile(rel, body, 0o640)
}

// writeNewFile writes a file nobody has written yet. The name is the second it
// was made in, and every report due at 07:00 is made in the same few.
func writeNewFile(root *os.Root, rel string, body []byte) error {
	ext := filepath.Ext(rel)
	for n := 1; ; n++ {
		name := rel
		if n > 1 {
			name = fmt.Sprintf("%s-%d%s", strings.TrimSuffix(rel, ext), n, ext)
		}
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if errors.Is(err, os.ErrExist) && n < 1000 {
			continue
		}
		if err != nil {
			return err
		}
		_, err = f.Write(body)
		return errors.Join(err, f.Close())
	}
}

// appendRows adds the rows of an incremental export to the file the runs
// before it wrote, so that it stays one document of its format. A file that is
// gone or empty (somebody collected it) is started again, and one that is not
// of this format is left alone. An error leaves the file as it was, because
// the next run sends the same rows again.
func appendRows(root *os.Root, rel, format string, body []byte) (err error) {
	f, err := root.OpenFile(rel, os.O_RDWR|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	if size == 0 || !info.Mode().IsRegular() {
		_, err = f.Write(body)
		return err
	}
	tail := make([]byte, min(size, 64))
	if _, err := f.ReadAt(tail, size-int64(len(tail))); err != nil {
		return err
	}
	// What the file has to begin with, and for CSV which columns it has.
	start := map[string]string{"json": "[", "ndjson": "{", "cef": "CEF:", "syslog": "<"}[format]
	if format == "csv" {
		header, rows, _ := bytes.Cut(body, []byte("\n"))
		start, body = string(header)+"\n", rows
	}
	head := make([]byte, min(size, int64(len(start))))
	if _, err := f.ReadAt(head, 0); err != nil {
		return err
	}
	kept := bytes.TrimRight(tail, " \r\n")
	if string(head) != start || format == "json" && !bytes.HasSuffix(kept, []byte("]")) {
		return fmt.Errorf("%s does not hold this export's rows as %s, so nothing was added to it: move it away or choose another file", rel, format)
	}
	at, rest := size, []byte(nil)
	switch {
	case format == "json":
		kept = bytes.TrimRight(bytes.TrimSuffix(kept, []byte("]")), " \r\n")
		at, rest = size-int64(len(tail)-len(kept)), tail[len(kept):]
		if string(kept) != "[" {
			body = append([]byte(","), body[1:]...)
		} else {
			body = body[1:]
		}
	case !bytes.HasSuffix(tail, []byte("\n")):
		body = append([]byte("\n"), body...)
	}
	if _, err = f.WriteAt(body, at); err == nil {
		err = f.Truncate(at + int64(len(body)))
	}
	if err != nil {
		_, undo := f.WriteAt(rest, at)
		return errors.Join(err, undo, f.Truncate(size))
	}
	return nil
}

func exportDir() string {
	if d := os.Getenv("MUSTRA_EXPORT_DIR"); d != "" {
		return filepath.Clean(d)
	}
	return "/var/lib/mustra/output"
}

// deliverSyslog sends an export to a syslog collector, through the same
// address checks as a webhook.
func deliverSyslog(ctx context.Context, cfg store.ExportConfig, body []byte, allowed map[string]bool) error {
	network := "udp"
	if strings.HasPrefix(cfg.Target, "tcp://") {
		network = "tcp"
	}
	addr := strings.TrimPrefix(strings.TrimPrefix(cfg.Target, "udp://"), "tcp://")
	conn, err := guardedDial(ctx, network, addr, allowed, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	packets := [][]byte{body}
	if network == "udp" && syslogLineFormats[cfg.Format] {
		// Over UDP a packet is a message: all rows in one were read as one,
		// and past 64 KB there is no such packet.
		packets = bytes.Split(bytes.TrimRight(body, "\n"), []byte("\n"))
		if cfg.Format == "csv" {
			packets = joinQuotedLines(packets)
		}
	}
	for i, p := range packets {
		if network == "udp" && len(p) > maxSyslogPacket {
			p = []byte(safeTruncate(string(p), maxSyslogPacket))
		}
		if i%100 == 99 {
			time.Sleep(5 * time.Millisecond) // nothing holds UDP back: more than the collector takes is lost
		}
		_ = conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
		if _, err := conn.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// joinQuotedLines puts CSV rows back together that hold a line break inside
// a quoted cell: with an odd number of quotes so far, the row goes on. Sent
// apart, the collector got two broken rows for one.
func joinQuotedLines(lines [][]byte) [][]byte {
	var rows [][]byte
	open := false
	for _, line := range lines {
		if open {
			last := len(rows) - 1
			rows[last] = append(append(rows[last], '\n'), line...)
		} else {
			rows = append(rows, bytes.Clone(line))
		}
		if bytes.Count(line, []byte{'"'})%2 == 1 {
			open = !open
		}
	}
	return rows
}

// syslogLineFormats have one row on each line, but for a line break inside
// a CSV cell.
var syslogLineFormats = map[string]bool{"ndjson": true, "csv": true, "cef": true, "syslog": true}

// maxSyslogPacket leaves room for the note safeTruncate adds: a UDP packet
// carries 65,507 bytes over IPv4.
const maxSyslogPacket = 65_000

// ---- HTTP ----

// listExportsResponse is what GET /api/connect/exports answers.
type listExportsResponse struct {
	Exports []exportView `json:"exports"`
}

// Export headers (an Authorization token for the webhook, typically) are
// a credential, and are kept as every other stored credential is: sealed
// in the vault, written but never read back through the API. The
// response says whether any are set and their names, so an operator can
// tell an export with a token from one without, and nothing more; a
// script running in a settings.manage session cannot collect them.

// exportHeadersAAD is the vault association for one export's headers.
func exportHeadersAAD(id string) string { return "export:" + id + ":headers" }

// exportHeaders opens the headers an export sends.
func (s *Server) exportHeaders(cfg store.ExportConfig) (map[string]string, error) {
	if cfg.HeadersSealed == "" {
		return cfg.Headers, nil
	}
	plain, err := s.openSetting(exportHeadersAAD(cfg.ID), cfg.HeadersSealed)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// sealExportHeaders puts headers on cfg in their stored form.
func (s *Server) sealExportHeaders(cfg *store.ExportConfig, headers map[string]string) error {
	cfg.Headers, cfg.HeadersSealed = nil, ""
	if len(headers) == 0 {
		return nil
	}
	raw, err := json.Marshal(headers)
	if err != nil {
		return err
	}
	sealed, err := s.sealSetting(exportHeadersAAD(cfg.ID), string(raw))
	if err != nil {
		return err
	}
	cfg.HeadersSealed = sealed
	return nil
}

// exportView is an export as the API answers it: its configuration
// without the headers' values.
type exportView struct {
	store.ExportConfig
	// Headers is never answered; see HeadersSet.
	Headers map[string]string `json:"headers,omitempty"`
	// HeadersSet says whether the export sends any headers.
	HeadersSet bool `json:"headers_set"`
	// HeaderNames are the headers it sends, by name.
	HeaderNames []string `json:"header_names,omitempty"`
}

func (s *Server) exportViewOf(cfg store.ExportConfig) exportView {
	v := exportView{ExportConfig: cfg}
	names := map[string]bool{}
	for k := range cfg.Headers {
		names[k] = true
	}
	if cfg.HeadersSealed != "" {
		// Names only; a sealed value that cannot be opened still counts
		// as set, which is what the operator needs to know to fix it.
		if h, err := s.exportHeaders(cfg); err == nil {
			for k := range h {
				names[k] = true
			}
		}
		v.HeadersSet = true
	}
	v.ExportConfig.Headers = nil
	for k := range names {
		v.HeaderNames = append(v.HeaderNames, k)
	}
	sort.Strings(v.HeaderNames)
	v.HeadersSet = v.HeadersSet || len(v.HeaderNames) > 0
	return v
}

func (s *Server) handleListExports(w http.ResponseWriter, r *http.Request) {
	cfgs, err := s.store.ListExportConfigs(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]exportView, 0, len(cfgs))
	for _, c := range cfgs {
		out = append(out, s.exportViewOf(c))
	}
	writeJSONResponse(w, listExportsResponse{Exports: out})
}

// exportBody is the body of POST /api/connect/exports and PUT
// /api/connect/exports/{id}.
type exportBody struct {
	store.ExportConfig
	// Headers are sent with every webhook post; put a token here rather
	// than in the URL. Write-only: they are stored sealed and never
	// answered. Omit the field to keep the stored headers; send {} to
	// remove them.
	Headers *map[string]string `json:"headers" api:"writeonly"`
}

func (s *Server) handleUpsertExport(w http.ResponseWriter, r *http.Request) {
	// A body without "enabled" does not switch it off: a new one is on, an
	// existing one stays as it is.
	enabled, err := enabledLeftOut(r, s.store.GetExportConfig, func(x *store.ExportConfig) bool { return x.Enabled })
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var in exportBody
	in.Enabled = enabled
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	body := in.ExportConfig
	body.Headers, body.HeadersSealed = nil, ""
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || body.Source == "" || body.Destination == "" {
		http.Error(w, "name, source and destination are required", http.StatusBadRequest)
		return
	}
	if !exportSources[exportSource(body.Source)] {
		http.Error(w, "unknown source", http.StatusBadRequest)
		return
	}
	if !exportDestinations[body.Destination] {
		http.Error(w, "destination must be webhook, file, syslog or servicenow_cmdb", http.StatusBadRequest)
		return
	}
	if body.Destination == destinationCMDB {
		if exportSource(body.Source) != sourceEndpoints {
			http.Error(w, "the ServiceNow CMDB takes endpoints only", http.StatusBadRequest)
			return
		}
		body.Target = firstNonEmpty(strings.TrimSpace(body.Target), cmdbDataSource)
		if len(body.Target) > 40 {
			http.Error(w, "the ServiceNow data source is at most 40 characters", http.StatusBadRequest)
			return
		}
	}
	if body.Format == "" {
		body.Format = "json" // what the form preselects; an empty one failed every run
	}
	if !exportFormats[body.Format] {
		http.Error(w, "format must be json, ndjson, csv, cef or syslog", http.StatusBadRequest)
		return
	}
	keptQuestion, redirected := "", false
	// The id is the server's to mint: a PUT edits an export that exists,
	// and a POST cannot choose one (it used to accept any string, slashes
	// and control characters included, and keep it as the row id).
	if id := r.PathValue("id"); id != "" {
		existing, err := s.store.GetExportConfig(r.Context(), id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if existing == nil {
			http.Error(w, "no such export", http.StatusNotFound)
			return
		}
		body.ID = id
		if exportSource(existing.Source) == sourceQuestion { // with another source, nobody checked the question
			keptQuestion = existing.SavedQuestionID
		}
		redirected = body.Destination != existing.Destination || body.Target != existing.Target
		if in.Headers == nil {
			if (existing.HeadersSealed != "" || len(existing.Headers) > 0) && body.Destination == "webhook" &&
				(existing.Destination != "webhook" || !sameServer(existing.Target, body.Target)) {
				http.Error(w, "enter the headers again to send them to a different server, or send {} to remove them", http.StatusBadRequest)
				return
			}
			// Headers omitted: keep what is stored. A row written before
			// headers were sealed is sealed on its way back.
			body.HeadersSealed = existing.HeadersSealed
			if body.HeadersSealed == "" && len(existing.Headers) > 0 {
				if err := s.sealExportHeaders(&body, existing.Headers); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}
	} else {
		body.ID = idgen.New("exp-")
		body.CreatedBy = auth.CurrentUser(r.Context()).Username
	}
	if in.Headers != nil {
		for k := range *in.Headers {
			if strings.TrimSpace(k) == "" || strings.ContainsAny(k, " \t\r\n:") {
				http.Error(w, "a header name cannot be empty or contain spaces, colons or line breaks", http.StatusBadRequest)
				return
			}
		}
		if err := s.sealExportHeaders(&body, *in.Headers); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	// Without its saved query every run fails. One deleted since is no reason
	// to refuse turning the export off.
	if exportSource(body.Source) == sourceQuestion && (body.SavedQuestionID == "" || body.SavedQuestionID != keptQuestion || redirected) {
		saved, err := s.store.GetSavedQuestion(r.Context(), body.SavedQuestionID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if saved == nil {
			http.Error(w, "choose a saved query that exists", http.StatusBadRequest)
			return
		}
		// An export sends the answer out of mustra, so its question, and
		// where it goes, are for those who may ask it in Interact.
		if !s.requireQuestion(w, r, *saved) {
			return
		}
	}
	cfg, err := s.store.UpsertExportConfig(r.Context(), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Not the target: a webhook's address holds its credential.
	s.audit(r.Context(), auditEvent{Action: "connect.export_save", Actor: auth.CurrentUser(r.Context()).Username, Target: cfg.Name, Severity: "notice",
		Detail: map[string]any{"id": cfg.ID, "source": cfg.Source, "destination": cfg.Destination, "enabled": cfg.Enabled}})
	writeJSONResponse(w, s.exportViewOf(*cfg))
}

func (s *Server) handleDeleteExport(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetExportConfig(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.store.DeleteExportConfig(r.Context(), r.PathValue("id")); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if existing != nil {
		s.audit(r.Context(), auditEvent{Action: "connect.export_delete", Actor: auth.CurrentUser(r.Context()).Username, Target: existing.Name, Severity: "notice",
			Detail: map[string]any{"id": existing.ID, "source": existing.Source, "destination": existing.Destination}})
	}
	w.WriteHeader(http.StatusNoContent)
}

// runExportResponse is what POST /api/connect/exports/{id}/run answers.
type runExportResponse struct {
	Cursor string `json:"cursor"`
	Rows   int    `json:"rows"`
}

// handleRunExport runs one export now. Used by the "Run now" button and by
// the scheduler, so a scheduled export and a manual one take exactly the
// same path — there is no second code path to drift.
func (s *Server) handleRunExport(w http.ResponseWriter, r *http.Request) {
	// It finishes and is recorded whether or not the browser waits: rows
	// delivered but not recorded would all be sent again.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cmdbRunLimit)
	defer cancel()
	name := nameBefore(r, s.store.GetExportConfig, func(x *store.ExportConfig) string { return x.Name })
	rows, newCursor, err := s.runExportNow(ctx, r.PathValue("id"), false)
	if errors.Is(err, errNoExport) {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if errors.Is(err, errExportRunning) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(ctx, auditEvent{Action: "connect.export_run", Actor: auth.CurrentUser(r.Context()).Username, Target: name, Severity: "notice",
		Detail: map[string]any{"id": r.PathValue("id"), "rows": rows}})
	writeJSONResponse(w, runExportResponse{Rows: rows, Cursor: newCursor})
}

var (
	errNoExport      = errors.New("no such export")
	errExportRunning = errors.New("that export is already running")
	errExportNotDue  = errors.New("the export is no longer due")
)

// runExportNow runs an export as it is saved now: one listed a moment ago may
// have been edited, paused, deleted or run since. One run at a time, because
// two that start from the same cursor send the same rows.
func (s *Server) runExportNow(ctx context.Context, id string, scheduled bool) (int, string, error) {
	if !s.runs.claim("export:" + id) {
		return 0, "", errExportRunning
	}
	defer s.runs.release("export:" + id)
	if scheduled {
		due, err := s.store.DueExports(ctx, id)
		if err != nil {
			return 0, "", err
		}
		if len(due) == 0 {
			return 0, "", errExportNotDue
		}
		return s.executeExport(ctx, due[0])
	}
	cfg, err := s.store.GetExportConfig(ctx, id)
	if err != nil {
		return 0, "", err
	}
	if cfg == nil {
		return 0, "", errNoExport
	}
	return s.executeExport(ctx, *cfg)
}

func (s *Server) saveExportCursor(ctx context.Context, cfg store.ExportConfig, c *exportCursor) {
	cursor := c.String()
	if cursor == "" {
		return
	}
	if err := s.store.SetExportCursor(ctx, cfg.ID, cfg.Source, cursor, c.seen(), c.open); err != nil {
		s.logger.Warn("save export cursor failed; the next run sends these rows again", "export", cfg.Name, "error", err)
	}
}

// executeExport is the shared body: gather, format, deliver, record.
func (s *Server) executeExport(ctx context.Context, cfg store.ExportConfig) (int, string, error) {
	if cfg.Destination == destinationCMDB {
		// The run is many requests: one started from the console finishes,
		// and is recorded, whether or not the browser waited for it.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmdbRunLimit)
		defer cancel()
		taken, err := s.exportCMDB(ctx, cfg)
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if err := s.store.RecordExportRun(context.WithoutCancel(ctx), cfg.ID, taken, msg); err != nil {
			s.logger.Warn("record export run failed", "export", cfg.Name, "error", err)
		}
		return taken, "", err
	}
	// What was sent is recorded even when ctx ended with the delivery.
	record := context.WithoutCancel(ctx)
	rows, cursor, err := s.runExport(ctx, cfg)
	if err != nil {
		_ = s.store.RecordExportRun(record, cfg.ID, 0, err.Error())
		return 0, "", err
	}
	if len(rows) == 0 {
		// Nothing new is a successful run, not a failure — and sending an
		// empty payload to a chat webhook every interval is how people
		// come to hate a tool.
		// A file that holds the whole state is the exception: left alone it
		// goes on showing rows that are gone.
		if cursor == nil && cfg.Destination == "file" && namesFile(cfg.Target) {
			if err := emptyExportFile(cfg); err != nil {
				_ = s.store.RecordExportRun(record, cfg.ID, 0, err.Error())
				return 0, "", err
			}
		}
		_ = s.store.RecordExportRun(record, cfg.ID, 0, "")
		s.saveExportCursor(record, cfg, cursor)
		return 0, cursor.String(), nil
	}

	body, contentType, err := formatRows(cfg.Format, rows, cfg)
	if err != nil {
		_ = s.store.RecordExportRun(record, cfg.ID, 0, err.Error())
		return 0, "", err
	}
	if err := s.deliver(ctx, cfg, body, contentType); err != nil {
		_ = s.store.RecordExportRun(record, cfg.ID, 0, err.Error())
		return 0, "", err
	}
	_ = s.store.RecordExportRun(record, cfg.ID, len(rows), "")
	s.saveExportCursor(record, cfg, cursor)
	s.logger.Info("export delivered", "export", cfg.Name, "source", cfg.Source,
		"destination", cfg.Destination, "rows", len(rows))
	return len(rows), cursor.String(), nil
}

// exportSchedulerLoop runs due exports. Deliberately the same one-minute
// tick as the patch scheduler rather than a second cadence to reason
// about; an interval is in minutes, so a minute is the finest resolution
// that means anything.
func (s *Server) exportSchedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			due, err := s.store.DueExports(ctx, "")
			if err != nil {
				s.logger.Warn("listing due exports failed", "error", err)
				continue
			}
			for _, cfg := range due {
				// Sequential on purpose: exports are I/O to someone else's
				// endpoint, and a fleet-wide burst of webhook posts is a
				// good way to get rate-limited by the thing you're
				// reporting to.
				_, _, err := s.runExportNow(ctx, cfg.ID, true)
				if err != nil && !errors.Is(err, errExportNotDue) && !errors.Is(err, errExportRunning) {
					s.logger.Warn("scheduled export failed", "export", cfg.Name, "error", err)
				}
			}
		}
	}
}

// lastSeen and retiredAt render an endpoint's timestamps for export. Last
// Seen is the whole point of keeping a retired row: it says when what the
// record describes was last true.
func lastSeen(a store.AgentRecord) string {
	if a.LastHeartbeat == nil {
		return a.FirstSeen.UTC().Format(time.RFC3339)
	}
	return a.LastHeartbeat.UTC().Format(time.RFC3339)
}

func retiredAt(a store.AgentRecord) string {
	if a.RetiredAt == nil {
		return ""
	}
	return a.RetiredAt.UTC().Format(time.RFC3339)
}
