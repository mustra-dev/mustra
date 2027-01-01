package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Forensic evidence: files, a directory, a process's memory or a triage
// set pulled off one endpoint, with a chain of custody.
//
// A request is an endpoint action like a kill: it goes through the shared
// gate (management rights, the evidence action group, approval policies),
// is audited before the command is sent, and is recorded as a run. The
// agent stages and hashes the artifact and uploads it in chunks on
// beacon.evidence.<agent id>, an agent-initiated request/reply like custom
// sensor queries: the broker has proven which agent is publishing, and the
// per-collection token in the command proves this upload is the one asked
// for. The server re-hashes what it received; a mismatch fails the item.
//
// Downloads are audited every time, before a byte is sent, and refused if
// the audit write fails: evidence nobody can account for having handed
// out is not evidence any more.

const (
	evidenceSettingRetention = "evidence_retention_days"
	evidenceSettingQuota     = "evidence_quota_gb"
	evidenceSettingMaxItem   = "evidence_max_item_mb"

	evidenceDefaultRetentionDays = 30
	evidenceDefaultQuotaGB       = 50
	evidenceDefaultMaxItemMB     = 4096
	// evidenceMaxChunk bounds one upload request's data; the agent sends
	// 512 KiB.
	evidenceMaxChunk = 1 << 20
	// evidenceStallAfter fails an item whose endpoint has said nothing for
	// this long: it went offline, or was rebuilt, mid-collection. One that was
	// only away carries on where it was (evidenceStalled).
	evidenceStallAfter = 6 * time.Hour
	// evidenceNoProgress begins the failure of an item that stalled.
	evidenceNoProgress = "no response: the endpoint reported no progress for "
)

// evidenceDefaultMB is the cap a request gets when it does not name one,
// per kind.
var evidenceDefaultMB = map[string]int64{
	proto.EvidenceFiles: 512, proto.EvidenceDirectory: 1024, proto.EvidenceTriage: 2048, proto.EvidenceMemory: 4096,
}

// evidenceStalled reports whether an item failed only because nothing was heard
// of it. The endpoint can still hold what it collected, and nobody can collect
// that a second time, so its upload is taken when it comes back.
func evidenceStalled(ev *store.Evidence) bool {
	return ev.State == store.EvidenceFailed && strings.HasPrefix(ev.Failure, evidenceNoProgress)
}

func evidenceDir() string {
	if d := os.Getenv("MUSTRA_EVIDENCE_DIR"); d != "" {
		return d
	}
	return "/var/lib/mustra/evidence"
}

var evidenceIDRe = regexp.MustCompile(`^ev-[0-9a-f]{32}$`)

func evidencePath(id string) string { return filepath.Join(evidenceDir(), id) }
func evidencePart(id string) string { return filepath.Join(evidenceDir(), id+".part") }

// --- settings ------------------------------------------------------------

// evidenceSettings is the storage policy for collected evidence.
type evidenceSettings struct {
	// RetentionDays is how long uploaded evidence is kept before its file
	// is deleted (the record and chain of custody stay). 0 keeps it until
	// someone deletes it.
	RetentionDays int `json:"retention_days"`
	// QuotaGB caps the total size of stored evidence; a collection that
	// would pass it is refused when its upload starts.
	QuotaGB int `json:"quota_gb" api:"required"`
	// MaxItemMB caps one collection. A request may ask for less, never more.
	MaxItemMB int `json:"max_item_mb" api:"required"`
	// UsedBytes is what stored and in-flight evidence takes up now.
	UsedBytes int64 `json:"used_bytes" api:"readonly"`
}

func (s *Server) loadEvidenceSettings(ctx context.Context) evidenceSettings {
	out, _ := s.readEvidenceSettings(ctx)
	return out
}

// readEvidenceSettings also says when a setting could not be read, and its
// default stands in for it.
func (s *Server) readEvidenceSettings(ctx context.Context) (evidenceSettings, error) {
	var failed error
	get := func(key string, def int) int {
		v, err := s.store.GetSetting(ctx, key)
		if err != nil {
			failed = err
			return def
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return def
		}
		return n
	}
	out := evidenceSettings{
		RetentionDays: get(evidenceSettingRetention, evidenceDefaultRetentionDays),
		QuotaGB:       get(evidenceSettingQuota, evidenceDefaultQuotaGB),
		MaxItemMB:     get(evidenceSettingMaxItem, evidenceDefaultMaxItemMB),
	}
	if out.QuotaGB == 0 {
		out.QuotaGB = evidenceDefaultQuotaGB
	}
	if out.MaxItemMB == 0 {
		out.MaxItemMB = evidenceDefaultMaxItemMB
	}
	out.UsedBytes, _ = s.store.EvidenceStoredBytes(ctx, "")
	return out, failed
}

func (s *Server) handleGetEvidenceSettings(w http.ResponseWriter, r *http.Request) {
	writeJSONResponse(w, s.loadEvidenceSettings(r.Context()))
}

func (s *Server) handlePutEvidenceSettings(w http.ResponseWriter, r *http.Request) {
	var in evidenceSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if in.RetentionDays < 0 || in.RetentionDays > 3650 {
		http.Error(w, "retention_days must be between 0 (keep until deleted) and 3650", http.StatusBadRequest)
		return
	}
	if in.QuotaGB < 1 || in.QuotaGB > 100000 {
		http.Error(w, "quota_gb must be between 1 and 100000", http.StatusBadRequest)
		return
	}
	if in.MaxItemMB < 1 || in.MaxItemMB > 16384 {
		http.Error(w, "max_item_mb must be between 1 and 16384 (the agent's own ceiling)", http.StatusBadRequest)
		return
	}
	who := auth.CurrentUser(r.Context()).Username
	for k, v := range map[string]int{evidenceSettingRetention: in.RetentionDays, evidenceSettingQuota: in.QuotaGB, evidenceSettingMaxItem: in.MaxItemMB} {
		if err := s.store.SetSetting(r.Context(), k, strconv.Itoa(v), who); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	s.audit(r.Context(), auditEvent{Action: "evidence.settings", Actor: who, Target: "evidence storage",
		Detail: map[string]any{"retention_days": in.RetentionDays, "quota_gb": in.QuotaGB, "max_item_mb": in.MaxItemMB}})
	writeJSONResponse(w, s.loadEvidenceSettings(r.Context()))
}

// --- request -------------------------------------------------------------

// collectEvidenceRequest is the body of POST /api/agents/{id}/evidence.
type collectEvidenceRequest struct {
	// Kind is files, directory, memory or triage.
	Kind string `json:"kind" api:"required"`
	// Paths are files or glob patterns (files), or the one directory
	// (directory). * and ? match within one folder; ** stands for any
	// number of folders (/var/www/**/*.php), needs a full path and an agent
	// that knows it, and follows no links.
	Paths []string `json:"paths,omitempty"`
	// PID and ProcessName pick the process for memory. The endpoint
	// refuses if that PID is no longer a process of that name. Without a
	// name, the name the endpoint last reported for the PID is used.
	PID         int32  `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	// Registers adds the registers of the threads to a Linux memory dump, for
	// a debugger. The process is stopped for a moment to read them. A
	// Windows dump always has them.
	Registers bool `json:"registers,omitempty"`
	// Reason is the case note: why this evidence is being taken. It goes
	// into the chain of custody and the audit log.
	Reason string `json:"reason" api:"required"`
	// MaxMB caps the artifact. Defaults per kind (files 512, directory
	// 1024, triage 2048, memory 4096) and never more than the server's
	// per-item limit.
	MaxMB int64 `json:"max_mb,omitempty"`
	// MaxFiles caps how many files a files or directory collection takes
	// (default 1000).
	MaxFiles int `json:"max_files,omitempty"`
	// Days is how far back a triage bundle's event logs reach (default 3).
	Days int `json:"days,omitempty"`
}

// collectEvidenceResponse is what POST /api/agents/{id}/evidence answers.
type collectEvidenceResponse struct {
	ID      string `json:"id"`
	RunID   string `json:"run_id"`
	State   string `json:"state"`
	Message string `json:"message"`
}

func (s *Server) handleCollectEvidence(w http.ResponseWriter, r *http.Request) {
	var req collectEvidenceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	maxMB, err := s.checkEvidenceRequest(r.Context(), &req)
	var out collectEvidenceResponse
	if err == nil {
		// Whoever asked may leave before the endpoint answers, and its answer
		// is recorded all the same.
		out, err = s.startEvidence(context.WithoutCancel(r.Context()), req, maxMB, r.PathValue("id"), auth.ClientIP(r), idgen.New("run-"), true)
	}
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSONResponse(w, out)
}

const (
	// evidenceBulkMax bounds one request: every endpoint may send up to the
	// item limit, and all of it goes into one quota.
	evidenceBulkMax = 100
	// evidenceBulkParallel is how many endpoints are asked at once.
	evidenceBulkParallel = 8
)

// collectEvidenceBulkRequest is the body of POST /api/evidence/bulk.
type collectEvidenceBulkRequest struct {
	// AgentIDs are the endpoints to collect from, at most 100. They are
	// named one by one: an empty list is refused, never every endpoint.
	AgentIDs []string `json:"agent_ids" api:"required"`
	// Collect is what to collect from each, as for one endpoint, except
	// that a process belongs to one endpoint, so memory is refused.
	Collect collectEvidenceRequest `json:"collect" api:"required"`
}

// collectEvidenceBulkResult is one endpoint's part of a bulk collection.
type collectEvidenceBulkResult struct {
	AgentID string `json:"agent_id"`
	// OK means the endpoint is collecting. What becomes of it is in its
	// own evidence record, as for one endpoint.
	OK         bool   `json:"ok"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Error      string `json:"error,omitempty"`
}

// collectEvidenceBulkResponse is what POST /api/evidence/bulk answers: one
// result per endpoint, in the order asked, and the run they are listed
// under.
type collectEvidenceBulkResponse struct {
	RunID   string                      `json:"run_id"`
	Started int                         `json:"started"`
	Failed  int                         `json:"failed"`
	Results []collectEvidenceBulkResult `json:"results"`
}

// resolveEvidenceBulk names exactly the endpoints in the body.
func resolveEvidenceBulk(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	a, err := bodyAgentsRequired("agent_ids")(s, r, body)
	if err != nil {
		return a, err
	}
	var b collectEvidenceBulkRequest
	_ = json.Unmarshal(body, &b)
	a.Summary = fmt.Sprintf("%s from %d endpoint(s)", evidenceLabel(store.Evidence{Kind: b.Collect.Kind, Paths: b.Collect.Paths}), len(a.Explicit))
	return a, nil
}

// handleCollectEvidenceBulk collects the same evidence from several named
// endpoints. The route gate has already checked every one of them, as it
// does for one endpoint.
func (s *Server) handleCollectEvidenceBulk(w http.ResponseWriter, r *http.Request) {
	var req collectEvidenceBulkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Collect.Kind) == proto.EvidenceMemory {
		http.Error(w, "process memory is collected from one endpoint at a time: a pid means nothing on another", http.StatusBadRequest)
		return
	}
	var ids []string
	for _, id := range req.AgentIDs {
		if id = strings.TrimSpace(id); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 || len(ids) > evidenceBulkMax {
		http.Error(w, fmt.Sprintf("name between 1 and %d endpoints", evidenceBulkMax), http.StatusBadRequest)
		return
	}
	// The caller leaving must not strand endpoints between "recorded" and
	// "sent": finish what was started.
	ctx := context.WithoutCancel(r.Context())
	maxMB, err := s.checkEvidenceRequest(ctx, &req.Collect)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	out := collectEvidenceBulkResponse{RunID: idgen.New("run-"), Results: make([]collectEvidenceBulkResult, len(ids))}
	label := evidenceLabel(store.Evidence{Kind: req.Collect.Kind, Paths: req.Collect.Paths})
	if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{ID: out.RunID, TargetDesc: fmt.Sprintf("%d endpoint(s)", len(ids)),
		AgentCount: len(ids), ScheduleName: label, TriggeredBy: auth.CurrentUser(ctx).Username}); err != nil {
		s.logger.Warn("record evidence run failed", "error", err)
	}
	sem := make(chan struct{}, evidenceBulkParallel)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			res, err := s.startEvidence(ctx, req.Collect, maxMB, id, auth.ClientIP(r), out.RunID, false)
			out.Results[i] = collectEvidenceBulkResult{AgentID: id, OK: err == nil, EvidenceID: res.ID}
			if err != nil {
				out.Results[i].Error = err.Error()
			}
		})
	}
	wg.Wait()
	for _, res := range out.Results {
		if res.OK {
			out.Started++
		} else {
			out.Failed++
		}
	}
	writeJSONResponse(w, out)
}

// checkEvidenceRequest holds a request to the bounds that do not depend on
// the endpoint, trims it, and returns its size cap in MB.
func (s *Server) checkEvidenceRequest(ctx context.Context, req *collectEvidenceRequest) (int64, error) {
	req.Kind = strings.TrimSpace(req.Kind)
	req.Reason = strings.TrimSpace(req.Reason)
	req.ProcessName = strings.TrimSpace(req.ProcessName)
	var paths []string
	for _, p := range req.Paths {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, p)
		}
	}
	if req.Reason == "" {
		return 0, httpError{http.StatusBadRequest, "a reason (the case note) is required: it is the first entry in the chain of custody"}
	}
	if utf8.RuneCountInString(req.Reason) > 2000 {
		return 0, httpError{http.StatusBadRequest, "the reason is limited to 2000 characters"}
	}
	defMB, ok := evidenceDefaultMB[req.Kind]
	if !ok {
		return 0, httpError{http.StatusBadRequest, "kind must be files, directory, memory or triage"}
	}
	switch req.Kind {
	case proto.EvidenceFiles:
		if len(paths) == 0 || len(paths) > 64 {
			return 0, httpError{http.StatusBadRequest, "name between 1 and 64 files or patterns"}
		}
	case proto.EvidenceDirectory:
		if len(paths) != 1 {
			return 0, httpError{http.StatusBadRequest, "name exactly one directory"}
		}
	case proto.EvidenceMemory:
		if req.PID <= 0 {
			return 0, httpError{http.StatusBadRequest, "a pid is required"}
		}
		paths = nil
	case proto.EvidenceTriage:
		paths = nil
	}
	if req.Registers && req.Kind != proto.EvidenceMemory {
		return 0, httpError{http.StatusBadRequest, "registers belong to a memory dump"}
	}
	for _, p := range paths {
		if len(p) > 1024 || strings.ContainsAny(p, "\x00\r\n") {
			return 0, httpError{http.StatusBadRequest, "a path is too long or contains a control character"}
		}
	}
	if req.MaxFiles < 0 || req.MaxFiles > 100000 || req.Days < 0 || req.Days > 90 || req.MaxMB < 0 {
		return 0, httpError{http.StatusBadRequest, "max_files must be at most 100000, days at most 90, max_mb positive"}
	}
	req.Paths = paths
	set := s.loadEvidenceSettings(ctx)
	maxMB := req.MaxMB
	if maxMB == 0 {
		maxMB = defMB
	}
	if maxMB > int64(set.MaxItemMB) {
		if req.MaxMB > 0 {
			return 0, httpError{http.StatusBadRequest, fmt.Sprintf("max_mb %d is over the server's per-item limit of %d MB", req.MaxMB, set.MaxItemMB)}
		}
		maxMB = int64(set.MaxItemMB)
	}
	if set.UsedBytes >= int64(set.QuotaGB)<<30 {
		return 0, httpError{http.StatusInsufficientStorage, fmt.Sprintf("evidence storage is full (%d MB of %d GB used); delete evidence or raise the quota", set.UsedBytes>>20, set.QuotaGB)}
	}
	return maxMB, nil
}

// startEvidence asks one endpoint for evidence, as the user in ctx, after
// checkEvidenceRequest. The error is what to tell the caller. ownRun is
// false when the caller has recorded the run.
func (s *Server) startEvidence(ctx context.Context, req collectEvidenceRequest, maxMB int64, agentID, clientIP, runID string, ownRun bool) (out collectEvidenceResponse, err error) {
	hostname, err := s.store.GetAgentHostname(ctx, agentID)
	if err != nil || hostname == "" {
		return out, httpError{http.StatusNotFound, "no endpoint with that id is in inventory"}
	}
	agentOS, _, _ := s.store.GetAgentOSArch(ctx, agentID)
	if req.Kind == proto.EvidenceFiles {
		if err := s.checkEvidencePatterns(ctx, agentID, agentOS, req.Paths); err != nil {
			return out, err
		}
	}
	if req.Kind == proto.EvidenceMemory {
		if agentOS == "darwin" {
			return out, httpError{http.StatusBadRequest, "process memory collection is not supported on macOS: reading another process's memory needs a debugger entitlement the agent does not have"}
		}
		if req.ProcessName == "" {
			req.ProcessName = s.cachedProcessName(ctx, agentID, req.PID)
		}
		if req.ProcessName == "" {
			return out, httpError{http.StatusBadRequest, "the process name is required, so the endpoint can refuse if the pid has been reused"}
		}
	}
	who := auth.CurrentUser(ctx).Username
	tokenRaw := make([]byte, 32)
	if _, err := rand.Read(tokenRaw); err != nil {
		return out, httpError{http.StatusInternalServerError, "no randomness"}
	}
	token := hex.EncodeToString(tokenRaw)
	ev := store.Evidence{
		ID: idgen.New("ev-"), AgentID: agentID, Hostname: hostname, Kind: req.Kind, Paths: req.Paths,
		PID: req.PID, ProcessName: req.ProcessName, Reason: req.Reason, RequestedBy: who,
		RunID: runID, ActionID: idgen.New("act-"), TokenHash: hashEvidenceToken(token),
		MaxBytes: maxMB << 20,
	}
	label := evidenceLabel(ev)
	// The audit row comes first and is not optional: a collection the log
	// cannot account for is not sent.
	if err := s.auditStrict(ctx, auditEvent{
		Action: "evidence.request", Actor: who, Target: hostname, AgentID: agentID, Severity: "warning",
		Detail: map[string]any{"evidence_id": ev.ID, "kind": ev.Kind, "paths": ev.Paths, "pid": ev.PID,
			"process": ev.ProcessName, "reason": ev.Reason, "max_bytes": ev.MaxBytes, "run_id": ev.RunID, "registers": req.Registers},
	}); err != nil {
		return out, httpError{http.StatusServiceUnavailable, "the audit log could not record this request, so it was not sent"}
	}
	if err := s.store.CreateEvidence(ctx, ev, clientIP); err != nil {
		return out, httpError{http.StatusInternalServerError, err.Error()}
	}
	out = collectEvidenceResponse{ID: ev.ID, RunID: ev.RunID} // it has a record from here on, also when it fails
	if ownRun {
		if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{ID: ev.RunID, TargetDesc: "device: " + hostname,
			AgentCount: 1, ScheduleName: label, TriggeredBy: who}); err != nil {
			s.logger.Warn("record evidence run failed", "error", err)
		}
	}
	if err := s.store.StartAgentAction(ctx, store.AgentAction{ID: ev.ActionID, RunID: ev.RunID, AgentID: agentID,
		Kind: "evidence", Summary: label, RequestedBy: who}); err != nil {
		s.logger.Warn("record evidence action failed", "error", err)
	}

	payload, err := json.Marshal(proto.AgentCommand{Cmd: "collect_evidence", RunID: ev.RunID, ActionID: ev.ActionID,
		Evidence: &proto.EvidenceJob{ID: ev.ID, Kind: ev.Kind, Token: token, Paths: ev.Paths, PID: ev.PID,
			ProcessName: ev.ProcessName, Registers: req.Registers, MaxBytes: ev.MaxBytes, MaxFiles: req.MaxFiles, Days: req.Days}})
	if err != nil {
		return out, httpError{http.StatusInternalServerError, err.Error()}
	}
	fail := func(reason, event string) string {
		_, _ = s.store.SetEvidenceState(ctx, ev.ID, store.EvidenceFailed, reason)
		_ = s.store.AddEvidenceEvent(ctx, ev.ID, "endpoint", event, reason, "")
		_ = s.store.FinishAgentAction(ctx, agentID, ev.ActionID, "failed", reason)
		return reason
	}
	data, err := s.commandAgent(ctx, agentID, payload, 30*time.Second)
	if err != nil {
		reason := "the endpoint did not respond: " + noReplyReason(err)
		if !mayHaveArrived(err) {
			return out, httpError{http.StatusGatewayTimeout, fail(reason, "no_response")}
		}
		// It may be collecting: a failed record would refuse what it sends.
		_ = s.store.AddEvidenceEvent(ctx, ev.ID, "endpoint", "no_response", reason, "")
		return out, httpError{http.StatusGatewayTimeout, reason + ". The record stays open, and the evidence appears there if the endpoint did receive it"}
	}
	var res proto.AgentCommandResult
	if err := json.Unmarshal(data, &res); err != nil {
		return out, httpError{http.StatusBadGateway, fail("malformed response from the endpoint", "refused")}
	}
	if !res.OK {
		reason := res.Error
		if strings.HasPrefix(reason, "unknown command") {
			reason = "this endpoint's agent predates evidence collection; update the agent"
		}
		return out, httpError{http.StatusConflict, fail(reason, "refused")}
	}
	_, _ = s.store.SetEvidenceState(ctx, ev.ID, store.EvidenceCollecting, "", store.EvidencePending)
	_ = s.store.AddEvidenceEvent(ctx, ev.ID, "endpoint", "collecting", res.Output, "")
	return collectEvidenceResponse{ID: ev.ID, RunID: ev.RunID, State: store.EvidenceCollecting,
		Message: "The endpoint is collecting. The evidence appears under Threat Response → Evidence once it has uploaded and its hash is verified."}, nil
}

// checkEvidencePatterns validates the patterns that use ** and refuses them
// for an agent that would read one as *: it would search a single level and
// return an incomplete collection that looks complete.
func (s *Server) checkEvidencePatterns(ctx context.Context, agentID, agentOS string, paths []string) error {
	windows := agentOS == "windows"
	recursive := false
	for _, p := range paths {
		if err := proto.CheckEvidencePattern(p, windows); err != nil {
			return httpError{http.StatusBadRequest, err.Error()}
		}
		recursive = recursive || proto.RecursiveEvidencePattern(p, windows)
	}
	if !recursive {
		return nil
	}
	agent, err := s.sbomAgent(ctx, agentID)
	if err != nil {
		return httpError{http.StatusInternalServerError, err.Error()}
	}
	var reported proto.AgentSettings
	if agent != nil {
		_ = json.Unmarshal(agent.Settings, &reported)
		if !reported.RecursiveGlobs {
			return httpError{http.StatusConflict, fmt.Sprintf("agent %s does not search folders recursively (**); upgrade it, or name each level with *", agent.AgentVersion)}
		}
	}
	return nil
}

func evidenceLabel(e store.Evidence) string {
	switch e.Kind {
	case proto.EvidenceMemory:
		return fmt.Sprintf("Collect memory of %s (pid %d)", e.ProcessName, e.PID)
	case proto.EvidenceTriage:
		return "Collect triage bundle"
	case proto.EvidenceDirectory:
		if len(e.Paths) > 0 {
			return "Collect directory " + e.Paths[0]
		}
		return "Collect directory"
	}
	if len(e.Paths) == 1 {
		return "Collect " + e.Paths[0]
	}
	return fmt.Sprintf("Collect %d files", len(e.Paths))
}

func hashEvidenceToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// --- upload (agent side of the bus) --------------------------------------

// evidenceLocks serialises the requests of one collection; uploads of
// different collections proceed side by side, up to evidenceWorkers.
var (
	evidenceLocksMu sync.Mutex
	evidenceLocks   = map[string]*sync.Mutex{}
)

const evidenceWorkers = 8

func evidenceLock(id string) *sync.Mutex {
	evidenceLocksMu.Lock()
	defer evidenceLocksMu.Unlock()
	m := evidenceLocks[id]
	if m == nil {
		m = &sync.Mutex{}
		evidenceLocks[id] = m
	}
	return m
}

func forgetEvidenceLock(id string) {
	evidenceLocksMu.Lock()
	delete(evidenceLocks, id)
	evidenceLocksMu.Unlock()
}

func (s *Server) subscribeEvidenceUploads(ctx context.Context) (*gonats.Subscription, error) {
	if err := os.MkdirAll(evidenceDir(), 0o750); err != nil {
		s.logger.Warn("evidence directory unavailable; uploads will fail until it exists", "dir", evidenceDir(), "error", err)
	}
	sem := make(chan struct{}, evidenceWorkers)
	return s.nc.Subscribe(bnats.EvidenceWildcard(), func(msg *gonats.Msg) {
		agentID := strings.TrimPrefix(msg.Subject, "beacon.evidence.")
		if agentID == "" || agentID == msg.Subject || !bnats.ValidAgentID(agentID) {
			return
		}
		if !s.agentReplyAllowed(ctx, msg, replyAgent, agentID) {
			return
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			reply := s.handleEvidenceUpload(ctx, agentID, msg.Data)
			if b, err := json.Marshal(reply); err == nil {
				s.respondToAgent(ctx, msg, replyAgent, agentID, b)
			}
		}()
	})
}

func evidenceAbort(format string, args ...any) proto.EvidenceUploadReply {
	return proto.EvidenceUploadReply{Abort: true, Error: fmt.Sprintf(format, args...)}
}

func (s *Server) handleEvidenceUpload(ctx context.Context, agentID string, data []byte) proto.EvidenceUploadReply {
	var up proto.EvidenceUpload
	if err := json.Unmarshal(data, &up); err != nil {
		return proto.EvidenceUploadReply{Error: "malformed upload request"}
	}
	if !evidenceIDRe.MatchString(up.ID) {
		return evidenceAbort("unknown evidence")
	}
	lock := evidenceLock(up.ID)
	lock.Lock()
	defer lock.Unlock()
	ev, err := s.store.GetEvidence(ctx, up.ID)
	if err != nil {
		return proto.EvidenceUploadReply{Error: "server error, try again"}
	}
	// One answer for "no such item", "another endpoint's" and "wrong
	// token", so the subject cannot be used to probe for evidence ids.
	if ev == nil || ev.AgentID != agentID ||
		subtle.ConstantTimeCompare([]byte(hashEvidenceToken(up.Token)), []byte(ev.TokenHash)) != 1 {
		s.logger.Warn("evidence upload refused: unknown id or token", "agent_id", agentID, "evidence_id", up.ID)
		return evidenceAbort("unknown evidence")
	}
	switch up.Op {
	case "fail":
		reason := safeTruncate(strings.TrimSpace(up.Name), 2000)
		if moved, _ := s.store.SetEvidenceState(ctx, ev.ID, store.EvidenceFailed, reason,
			store.EvidencePending, store.EvidenceCollecting, store.EvidenceUploading); moved {
			_ = s.store.AddEvidenceEvent(ctx, ev.ID, "endpoint", "failed", reason, "")
			_ = os.Remove(evidencePart(ev.ID))
		}
		return proto.EvidenceUploadReply{OK: true}
	case "begin":
		return s.evidenceBegin(ctx, ev, up)
	case "chunk":
		return s.evidenceChunk(ctx, ev, up)
	case "finish":
		return s.evidenceFinish(ctx, ev)
	}
	return proto.EvidenceUploadReply{Error: "unknown upload operation"}
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) evidenceBegin(ctx context.Context, ev *store.Evidence, up proto.EvidenceUpload) proto.EvidenceUploadReply {
	switch ev.State {
	case store.EvidencePending, store.EvidenceCollecting, store.EvidenceUploading:
	case store.EvidenceFailed:
		if !evidenceStalled(ev) {
			return evidenceAbort("this evidence is %s and accepts no upload", ev.State)
		}
	case store.EvidenceUploaded:
		// The agent missed the reply to its finish; it is already done.
		return proto.EvidenceUploadReply{OK: true, Offset: ev.SizeBytes}
	default:
		return evidenceAbort("this evidence is %s and accepts no upload", ev.State)
	}
	up.SHA256 = strings.ToLower(up.SHA256)
	if up.Size < 0 || !sha256Hex.MatchString(up.SHA256) {
		return evidenceAbort("an upload must declare its size and SHA-256")
	}
	if up.Size > ev.MaxBytes {
		s.failEvidence(ctx, ev.ID, fmt.Sprintf("the endpoint produced %d bytes, more than the %d-byte cap", up.Size, ev.MaxBytes))
		return evidenceAbort("larger than the cap")
	}
	resumed := ev.State == store.EvidenceUploading
	if resumed && (ev.SizeBytes != up.Size || ev.SHA256Agent != up.SHA256) {
		s.failEvidence(ctx, ev.ID, "the endpoint declared a different artifact when it resumed")
		return evidenceAbort("a different artifact than the one being uploaded")
	}
	if !resumed {
		set := s.loadEvidenceSettings(ctx)
		used, err := s.store.EvidenceStoredBytes(ctx, ev.ID)
		if err != nil {
			return proto.EvidenceUploadReply{Error: "server error, try again"}
		}
		if quota := int64(set.QuotaGB) << 30; used+up.Size > quota {
			s.failEvidence(ctx, ev.ID, fmt.Sprintf("storing %d MB would pass the evidence quota (%d MB of %d GB used); delete evidence or raise the quota",
				up.Size>>20, used>>20, set.QuotaGB))
			return evidenceAbort("the evidence quota is full")
		}
	}
	var manifest []byte
	if up.Manifest != nil {
		manifest, _ = json.Marshal(up.Manifest)
		if len(manifest) > 8<<20 {
			manifest, _ = json.Marshal(map[string]any{"format": up.Manifest.Format, "notes": []string{"the manifest was too large to keep"}})
		}
	}
	name := sanitizeEvidenceName(up.Name)
	if err := os.MkdirAll(evidenceDir(), 0o750); err != nil {
		return proto.EvidenceUploadReply{Error: "the server cannot store evidence: " + err.Error()}
	}
	var offset int64
	if fi, err := os.Stat(evidencePath(ev.ID)); resumed && err == nil {
		// All of it is here: only recording that failed (evidenceFinish).
		offset = fi.Size()
	} else if fi, err := os.Stat(evidencePart(ev.ID)); err == nil {
		offset = fi.Size()
	}
	if offset > up.Size {
		_ = os.Remove(evidencePart(ev.ID))
		offset = 0
	}
	if up.Size == 0 {
		// An empty file sends no chunk, and that it was empty is evidence.
		if err := os.WriteFile(evidencePart(ev.ID), nil, 0o640); err != nil {
			return proto.EvidenceUploadReply{Error: "the server cannot store evidence: " + err.Error()}
		}
	}
	if err := s.store.BeginEvidenceUpload(ctx, ev.ID, name, up.Size, up.SHA256, manifest); err != nil {
		return proto.EvidenceUploadReply{Error: "server error, try again"}
	}
	if resumed {
		_ = s.store.AddEvidenceEvent(ctx, ev.ID, "endpoint", "upload_resumed", fmt.Sprintf("at byte %d of %d", offset, up.Size), "")
	} else {
		_ = s.store.AddEvidenceEvent(ctx, ev.ID, "endpoint", "upload_started",
			fmt.Sprintf("%s, %d bytes, SHA-256 on the endpoint %s", name, up.Size, up.SHA256), "")
	}
	return proto.EvidenceUploadReply{OK: true, Offset: offset}
}

// evidenceBeginAgain has an agent whose upload stalled part way start it over:
// it retries from the beginning on a refusal at offset 0.
func evidenceBeginAgain() proto.EvidenceUploadReply {
	return proto.EvidenceUploadReply{Error: "the upload stalled and has to begin again"}
}

func (s *Server) evidenceChunk(ctx context.Context, ev *store.Evidence, up proto.EvidenceUpload) proto.EvidenceUploadReply {
	if ev.State != store.EvidenceUploading {
		if ev.State == store.EvidenceUploaded {
			return proto.EvidenceUploadReply{OK: true, Offset: ev.SizeBytes}
		}
		if evidenceStalled(ev) {
			return evidenceBeginAgain()
		}
		return evidenceAbort("this evidence is %s and accepts no upload", ev.State)
	}
	part := evidencePart(ev.ID)
	var have int64
	if fi, err := os.Stat(part); err == nil {
		have = fi.Size()
	}
	if up.Offset != have {
		return proto.EvidenceUploadReply{Error: "out of order", Offset: have}
	}
	if len(up.Data) == 0 || len(up.Data) > evidenceMaxChunk || have+int64(len(up.Data)) > ev.SizeBytes {
		return evidenceAbort("a chunk must be 1 byte to 1 MiB and end within the declared size")
	}
	f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return proto.EvidenceUploadReply{Error: "the server cannot store evidence: " + err.Error(), Offset: have}
	}
	n, werr := f.Write(up.Data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		// A short write leaves the file at some length; the next request
		// learns it and resumes from there.
		if fi, err := os.Stat(part); err == nil {
			have = fi.Size()
		}
		return proto.EvidenceUploadReply{Error: "write failed on the server", Offset: have}
	}
	have += int64(n)
	_ = s.store.SetEvidenceReceived(ctx, ev.ID, have)
	return proto.EvidenceUploadReply{OK: true, Offset: have}
}

func (s *Server) evidenceFinish(ctx context.Context, ev *store.Evidence) proto.EvidenceUploadReply {
	if ev.State == store.EvidenceUploaded {
		return proto.EvidenceUploadReply{OK: true, Offset: ev.SizeBytes}
	}
	if evidenceStalled(ev) {
		return evidenceBeginAgain()
	}
	if ev.State != store.EvidenceUploading {
		return evidenceAbort("this evidence is %s", ev.State)
	}
	part := evidencePart(ev.ID)
	if _, err := os.Stat(evidencePath(ev.ID)); err == nil {
		// Stored by an earlier finish that could not record it: the agent
		// was told to try again.
		part = evidencePath(ev.ID)
	}
	f, err := os.Open(part)
	if err != nil {
		return proto.EvidenceUploadReply{Error: "nothing has been received yet"}
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	f.Close()
	if err != nil {
		return proto.EvidenceUploadReply{Error: "reading what was received failed: " + err.Error(), Offset: n}
	}
	if n != ev.SizeBytes {
		return proto.EvidenceUploadReply{Error: fmt.Sprintf("received %d of %d bytes", n, ev.SizeBytes), Offset: n}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != ev.SHA256Agent {
		_ = os.Remove(part)
		reason := fmt.Sprintf("hash mismatch: the endpoint reported SHA-256 %s, the server received %s", ev.SHA256Agent, sum)
		s.failEvidence(ctx, ev.ID, reason)
		s.audit(ctx, auditEvent{Action: "evidence.hash_mismatch", Actor: "server", Target: ev.Hostname, AgentID: ev.AgentID,
			Outcome: "failed", Severity: "warning", Detail: map[string]any{"evidence_id": ev.ID, "endpoint_sha256": ev.SHA256Agent, "server_sha256": sum}})
		return evidenceAbort("the received bytes do not match the endpoint's hash")
	}
	if err := os.Rename(part, evidencePath(ev.ID)); err != nil {
		return proto.EvidenceUploadReply{Error: "the server could not store the evidence: " + err.Error()}
	}
	if err := s.store.FinishEvidenceUpload(ctx, ev.ID, sum, n); err != nil {
		return proto.EvidenceUploadReply{Error: "server error, try again"}
	}
	_ = s.store.AddEvidenceEvent(ctx, ev.ID, "server", "verified",
		fmt.Sprintf("%d bytes received; SHA-256 %s matches the endpoint's", n, sum), "")
	s.audit(ctx, auditEvent{Action: "evidence.uploaded", Actor: "server", Target: ev.Hostname, AgentID: ev.AgentID,
		Detail: map[string]any{"evidence_id": ev.ID, "kind": ev.Kind, "bytes": n, "sha256": sum, "requested_by": ev.RequestedBy}})
	s.notify(ctx, "info", "Threat Response", "Evidence collected from "+ev.Hostname,
		fmt.Sprintf("%s, requested by %s, is ready to download.", evidenceLabel(*ev), ev.RequestedBy), "/hunt#evidence")
	forgetEvidenceLock(ev.ID)
	return proto.EvidenceUploadReply{OK: true, Offset: n}
}

// failEvidence marks an item failed (from any in-progress state) and
// records why.
func (s *Server) failEvidence(ctx context.Context, id, reason string) {
	if moved, _ := s.store.SetEvidenceState(ctx, id, store.EvidenceFailed, reason,
		store.EvidencePending, store.EvidenceCollecting, store.EvidenceUploading); moved {
		_ = s.store.AddEvidenceEvent(ctx, id, "server", "failed", reason, "")
	}
	_ = os.Remove(evidencePart(id))
}

// stallEvidence fails an item nothing was heard of for evidenceStallAfter, and
// its action, which nothing else would close.
func (s *Server) stallEvidence(ctx context.Context, id string) {
	reason := evidenceNoProgress + "6 hours (offline, or the agent was reinstalled). If it still has the evidence, it sends it when it is back"
	s.failEvidence(ctx, id, reason)
	if ev, err := s.store.GetEvidence(ctx, id); err == nil && ev != nil && ev.State == store.EvidenceFailed {
		_ = s.store.FinishAgentAction(ctx, ev.AgentID, ev.ActionID, "failed", reason)
	}
}

func sanitizeEvidenceName(n string) string {
	n = filepath.Base(strings.ReplaceAll(strings.TrimSpace(n), `\`, "/"))
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`/\:*?"<>|;`, r) {
			return '_'
		}
		return r
	}, n)
	if n == "" || n == "." || n == ".." || n == "/" {
		return "evidence.bin"
	}
	return strings.ToValidUTF8(n[:min(len(n), 150)], "")
}

// evidenceActionResult closes an item from the agent's durable outcome:
// a failure the endpoint reported, when the item is still in progress.
// Success needs nothing here; the verified upload already recorded it.
func (s *Server) evidenceActionResult(ctx context.Context, res proto.AgentActionResult) error {
	ev, err := s.store.GetEvidenceByAction(ctx, res.AgentID, res.ActionID)
	if err != nil || ev == nil {
		return err
	}
	if !res.OK {
		reason := strings.TrimSpace(res.Detail)
		if reason == "" {
			reason = "the endpoint reported a failure"
		}
		reason = safeTruncate(reason, 2000)
		s.failEvidence(ctx, ev.ID, reason)
	}
	return nil
}

// --- reading, downloading, deleting --------------------------------------

type listEvidenceResponse struct {
	Evidence []store.Evidence `json:"evidence"`
	Settings evidenceSettings `json:"settings"`
}

// evidenceVisible reports whether the caller's management rights reach
// the endpoint the evidence came from.
func (s *Server) evidenceVisible(ctx context.Context, agentID string) (bool, error) {
	scope, err := s.endpointScope(ctx)
	if err != nil {
		return false, err
	}
	return scope == nil || scope[agentID], nil
}

func (s *Server) handleListEvidence(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scope, err := s.endpointScope(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	list, err := s.store.ListEvidence(ctx, r.URL.Query().Get("agent_id"), scopeIDs(scope), 500)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for i := range list {
		list[i].Manifest = nil // the detail route carries it
	}
	writeJSONResponse(w, listEvidenceResponse{Evidence: list, Settings: s.loadEvidenceSettings(ctx)})
}

type evidenceDetailResponse struct {
	Evidence store.Evidence        `json:"evidence"`
	Custody  []store.EvidenceEvent `json:"custody"`
}

func (s *Server) loadVisibleEvidence(w http.ResponseWriter, r *http.Request) *store.Evidence {
	id := r.PathValue("id")
	if !evidenceIDRe.MatchString(id) {
		http.Error(w, "no such evidence", http.StatusNotFound)
		return nil
	}
	ev, err := s.store.GetEvidence(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil
	}
	if ev == nil {
		http.Error(w, "no such evidence", http.StatusNotFound)
		return nil
	}
	ok, err := s.evidenceVisible(r.Context(), ev.AgentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil
	}
	if !ok {
		http.Error(w, "that endpoint is outside your management rights", http.StatusForbidden)
		return nil
	}
	return ev
}

func (s *Server) handleGetEvidence(w http.ResponseWriter, r *http.Request) {
	ev := s.loadVisibleEvidence(w, r)
	if ev == nil {
		return
	}
	custody, err := s.store.ListEvidenceEvents(r.Context(), ev.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, evidenceDetailResponse{Evidence: *ev, Custody: custody})
}

// evidenceNoteRequest is the body of POST /api/evidence/{id}/notes.
type evidenceNoteRequest struct {
	// Note is what the investigator found or did, at most 4,000 characters.
	// Like the rest of the chain of custody, it cannot be edited or removed.
	Note string `json:"note" api:"required"`
}

const evidenceNoteMax = 4000

// handleAddEvidenceNote appends an investigator's note to an item's chain of
// custody. The item may be deleted or expired: its record is still the case's.
func (s *Server) handleAddEvidenceNote(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ev := s.loadVisibleEvidence(w, r)
	if ev == nil {
		return
	}
	var req evidenceNoteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(req.Note)
	if note == "" || utf8.RuneCountInString(note) > evidenceNoteMax || strings.ContainsRune(note, 0) {
		http.Error(w, "a note needs 1 to 4,000 characters of text", http.StatusBadRequest)
		return
	}
	who := auth.CurrentUser(ctx).Username
	// Not the text: the audit log has more readers, and goes to more places,
	// than evidence does.
	if err := s.auditStrict(ctx, auditEvent{Action: "evidence.note", Actor: who, Target: ev.Hostname, AgentID: ev.AgentID,
		Severity: "info", Detail: map[string]any{"evidence_id": ev.ID}}); err != nil {
		http.Error(w, "the audit log could not record this note, so it was not added", http.StatusServiceUnavailable)
		return
	}
	if err := s.store.AddEvidenceEvent(ctx, ev.ID, who, "note", note, auth.ClientIP(r)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDownloadEvidence(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ev := s.loadVisibleEvidence(w, r)
	if ev == nil {
		return
	}
	if ev.State != store.EvidenceUploaded {
		http.Error(w, "this evidence is "+ev.State+"; only uploaded evidence can be downloaded", http.StatusConflict)
		return
	}
	f, err := os.Open(evidencePath(ev.ID))
	if err != nil {
		http.Error(w, "the evidence file is missing from the server's storage", http.StatusGone)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		http.Error(w, "the evidence file cannot be read from the server's storage", http.StatusGone)
		return
	}
	who := auth.CurrentUser(ctx).Username
	ip := auth.ClientIP(r)
	if err := s.auditStrict(ctx, auditEvent{Action: "evidence.download", Actor: who, Target: ev.Hostname, AgentID: ev.AgentID,
		Severity: "notice", Detail: map[string]any{"evidence_id": ev.ID, "file": ev.FileName, "bytes": ev.SizeBytes, "sha256": ev.SHA256Server}}); err != nil {
		http.Error(w, "the audit log could not record this download, so it was refused", http.StatusServiceUnavailable)
		return
	}
	if err := s.store.AddEvidenceEvent(ctx, ev.ID, who, "downloaded", ev.FileName, ip); err != nil {
		http.Error(w, "the chain of custody could not record this download, so it was refused", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": ev.FileName}))
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Evidence-SHA256", ev.SHA256Server)
	// Hashed as it goes out: a stored file that no longer matches what was
	// verified on arrival is said loudly in the custody record, since the
	// download itself cannot be taken back.
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), f); err != nil {
		return
	}
	if sum := hex.EncodeToString(h.Sum(nil)); sum != ev.SHA256Server {
		bg := context.WithoutCancel(ctx)
		_ = s.store.AddEvidenceEvent(bg, ev.ID, "server", "integrity_failure",
			fmt.Sprintf("the stored file's SHA-256 is now %s, not the %s verified on arrival", sum, ev.SHA256Server), "")
		s.audit(bg, auditEvent{Action: "evidence.integrity_failure", Actor: "server", Target: ev.Hostname, AgentID: ev.AgentID,
			Outcome: "failed", Severity: "warning", Detail: map[string]any{"evidence_id": ev.ID, "sha256_now": sum, "sha256_verified": ev.SHA256Server}})
	}
}

func (s *Server) handleDeleteEvidence(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ev := s.loadVisibleEvidence(w, r)
	if ev == nil {
		return
	}
	if ev.State == store.EvidenceDeleted || ev.State == store.EvidenceExpired {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	who := auth.CurrentUser(ctx).Username
	if err := s.auditStrict(ctx, auditEvent{Action: "evidence.delete", Actor: who, Target: ev.Hostname, AgentID: ev.AgentID,
		Severity: "warning", Detail: map[string]any{"evidence_id": ev.ID, "file": ev.FileName, "sha256": ev.SHA256Server, "state": ev.State}}); err != nil {
		http.Error(w, "the audit log could not record this deletion, so it was refused", http.StatusServiceUnavailable)
		return
	}
	lock := evidenceLock(ev.ID)
	lock.Lock()
	err := s.removeEvidenceFiles(ev.ID)
	if err == nil {
		err = s.store.MarkEvidenceRemoved(ctx, ev.ID, store.EvidenceDeleted, who)
	}
	lock.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvidenceEvent(ctx, ev.ID, who, "deleted", "the file was deleted; this record is kept", auth.ClientIP(r))
	forgetEvidenceLock(ev.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) removeEvidenceFiles(id string) error {
	for _, p := range []string{evidencePath(id), evidencePart(id)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("deleting the evidence file: %w", err)
		}
	}
	return nil
}

// --- retention -----------------------------------------------------------

func (s *Server) evidenceRetentionLoop(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		s.evidenceRetentionPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// evidenceRetentionPass expires uploaded evidence past the retention
// period and fails collections whose endpoint stopped reporting.
func (s *Server) evidenceRetentionPass(ctx context.Context) {
	set, err := s.readEvidenceSettings(ctx)
	if err != nil {
		// The default could delete what is to be kept longer.
		s.logger.Warn("evidence retention skipped: its setting could not be read", "error", err)
	} else if set.RetentionDays > 0 {
		ids, err := s.store.ExpiredEvidence(ctx, time.Now().Add(-time.Duration(set.RetentionDays)*24*time.Hour))
		if err != nil {
			s.logger.Warn("evidence retention failed", "error", err)
		}
		for _, id := range ids {
			lock := evidenceLock(id)
			lock.Lock()
			err := s.removeEvidenceFiles(id)
			if err == nil {
				err = s.store.MarkEvidenceRemoved(ctx, id, store.EvidenceExpired, "retention")
			}
			lock.Unlock()
			forgetEvidenceLock(id)
			if err != nil {
				s.logger.Warn("evidence expiry failed", "id", id, "error", err)
				continue
			}
			_ = s.store.AddEvidenceEvent(ctx, id, "server", "expired",
				fmt.Sprintf("deleted after the %d-day retention period; this record is kept", set.RetentionDays), "")
			s.audit(ctx, auditEvent{Action: "evidence.expire", Actor: "server", Target: id,
				Detail: map[string]any{"evidence_id": id, "retention_days": set.RetentionDays}})
		}
	}
	stalled, err := s.store.StalledEvidence(ctx, time.Now().Add(-evidenceStallAfter))
	if err != nil {
		return
	}
	for _, id := range stalled {
		lock := evidenceLock(id)
		lock.Lock()
		s.stallEvidence(ctx, id)
		lock.Unlock()
		forgetEvidenceLock(id)
	}
}
