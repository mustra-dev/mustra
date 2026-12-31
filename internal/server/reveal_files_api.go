package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// What an operator does about a file Reveal found: label it, tell the person
// at the endpoint, quarantine it, delete it, and put a quarantined file back.
//
// Only a file a finding names can be acted on, and only the content that was
// found: the request carries the hash the operator was looking at, it has to
// be the finding's, and the endpoint checks it again on the file it opened
// (internal/agent/reveal_files.go). An action is recorded and audited before
// it is sent, and is done only when the endpoint says so.

const (
	// revealFileStale is how long an unanswered action keeps another one on
	// the same file from starting.
	revealFileStale = 10 * time.Minute
	revealFilesKept = 90 * 24 * time.Hour

	revealMaxLabel   = 60
	revealMaxNote    = 500
	revealMaxTitle   = 120
	revealMaxMessage = 2000
)

// revealFileLabels name each action for people. The keys are the actions.
var revealFileLabels = map[string]string{
	"quarantine": "Quarantine file", "delete": "Delete file", "notify": "Notify about file",
	"restore": "Restore quarantined file", "discard": "Delete quarantined file",
}

// revealLabelRequest is the body of PUT /api/agents/{id}/reveal/label.
type revealLabelRequest struct {
	Path string `json:"path" api:"required"`
	// SHA256 is the finding's hash: the label is for that content.
	SHA256 string `json:"sha256" api:"required"`
	// Label is a short classification, such as "test data". Empty removes it.
	Label string `json:"label"`
	Note  string `json:"note"`
}

func (s *Server) handleSetRevealLabel(w http.ResponseWriter, r *http.Request) {
	var req revealLabelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Path == "" || req.SHA256 == "" {
		http.Error(w, "path and sha256 are the finding's, and both are needed; a finding without a hash needs a scan by agent "+revealLevel1Agent, http.StatusBadRequest)
		return
	}
	l := store.RevealLabel{AgentID: r.PathValue("id"), Path: req.Path, SHA256: req.SHA256, Label: strings.TrimSpace(req.Label),
		Note: strings.TrimSpace(req.Note), SetBy: auth.CurrentUser(r.Context()).Username}
	if len(l.Label) > revealMaxLabel || len(l.Note) > revealMaxNote {
		http.Error(w, fmt.Sprintf("a label is at most %d characters and its note %d", revealMaxLabel, revealMaxNote), http.StatusBadRequest)
		return
	}
	switch status, why := s.checkRevealFinding(r.Context(), l.AgentID, l.Path, l.SHA256); status {
	case 0:
	case http.StatusNotFound:
		http.Error(w, why, http.StatusNotFound)
		return
	case http.StatusConflict:
		http.Error(w, why, http.StatusConflict)
		return
	default:
		http.Error(w, why, http.StatusInternalServerError)
		return
	}
	l, err := s.store.SetRevealLabel(r.Context(), l)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	host, _ := s.store.GetAgentHostname(r.Context(), l.AgentID)
	s.audit(r.Context(), auditEvent{Action: "reveal.label", Actor: l.SetBy, Target: host, AgentID: l.AgentID, Severity: "notice",
		Detail: map[string]any{"path": l.Path, "sha256": l.SHA256, "label": l.Label, "note": l.Note}})
	writeJSONResponse(w, l)
}

// checkRevealFinding reports whether a finding names this content of this
// file: 0, or the status to refuse with and why. Callers that act on the file
// refuse an empty sum themselves.
func (s *Server) checkRevealFinding(ctx context.Context, agentID, path, sum string) (int, string) {
	hashes, err := s.store.RevealFindingHashes(ctx, agentID, path)
	switch {
	case err != nil:
		return http.StatusInternalServerError, err.Error()
	case len(hashes) == 0:
		return http.StatusNotFound, "no finding names that file on this endpoint"
	case sum == "":
		return 0, "" // a notification, for a finding from an older agent
	case !slices.ContainsFunc(hashes, func(h string) bool { return h != "" }):
		return http.StatusConflict, "this finding does not say which content was found; update the agent to " + revealLevel1Agent + " and scan again"
	case !slices.Contains(hashes, sum):
		return http.StatusConflict, "the file has been scanned again and has other content now; reload the results"
	}
	return 0, ""
}

// revealFileRequest is the body of POST /api/agents/{id}/reveal/files.
type revealFileRequest struct {
	// Action is quarantine, delete or notify for a file a finding names, and
	// restore or discard (delete for good) for one in quarantine.
	Action string `json:"action" api:"required"`
	// Path and SHA256 are the finding's. The endpoint acts only if the file
	// still has that content.
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	// FileID names a file in quarantine, for restore and discard.
	FileID string `json:"file_id,omitempty"`
	// Title and Message are what the signed-in user is shown, for notify.
	Title   string `json:"title,omitempty"`
	Message string `json:"message,omitempty"`
}

// revealFileResponse is what POST /api/agents/{id}/reveal/files answers when
// the endpoint has accepted the action. The outcome comes later: read GET
// /api/reveal/file-actions.
type revealFileResponse struct {
	ID      string `json:"id"`
	RunID   string `json:"run_id"`
	State   string `json:"state"` // started, or delivered for a notification
	Message string `json:"message"`
}

// revealFileActionsResponse is what GET /api/reveal/file-actions answers:
// every file in quarantine, and the latest other actions.
type revealFileActionsResponse struct {
	Actions []store.RevealFileAction `json:"actions"`
}

func (s *Server) handleRevealFileActions(w http.ResponseWriter, r *http.Request) {
	scope, err := s.endpointScope(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, err := s.store.ListRevealFileActions(r.Context(), scopeIDs(scope))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []store.RevealFileAction{}
	}
	writeJSONResponse(w, revealFileActionsResponse{Actions: rows})
}

// resolveRevealFile names the action and the file, so an approver knows what
// they are agreeing to.
func resolveRevealFile(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	a, err := pathAgent("id")(s, r, body)
	if err != nil {
		return a, err
	}
	var req revealFileRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return a, httpError{http.StatusBadRequest, "invalid JSON body"}
	}
	label, ok := revealFileLabels[req.Action]
	if !ok {
		return a, httpError{http.StatusBadRequest, "action must be quarantine, delete, notify, restore or discard"}
	}
	path := req.Path
	if req.Action == "restore" || req.Action == "discard" {
		f, err := s.store.GetRevealQuarantined(r.Context(), r.PathValue("id"), req.FileID)
		if err != nil {
			return a, err
		}
		if f == nil {
			return a, httpError{http.StatusNotFound, "no such file is in this endpoint's quarantine"}
		}
		path = f.Path
	}
	a.Summary = "Reveal: " + label + " " + safeTruncate(path, 300)
	return a, nil
}

func (s *Server) handleRevealFile(w http.ResponseWriter, r *http.Request) {
	var req revealFileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Action == "" {
		http.Error(w, "an action is needed", http.StatusBadRequest)
		return
	}
	res, status, why := s.startRevealFile(r.Context(), auth.CurrentUser(r.Context()).Username, r.PathValue("id"), req)
	// Spelled out per status for the API reference's drift check.
	switch status {
	case http.StatusAccepted:
	case http.StatusBadRequest:
		http.Error(w, why, http.StatusBadRequest)
		return
	case http.StatusNotFound:
		http.Error(w, why, http.StatusNotFound)
		return
	case http.StatusConflict:
		http.Error(w, why, http.StatusConflict)
		return
	case http.StatusUnprocessableEntity:
		http.Error(w, why, http.StatusUnprocessableEntity)
		return
	case http.StatusBadGateway:
		http.Error(w, why, http.StatusBadGateway)
		return
	case http.StatusGatewayTimeout:
		http.Error(w, why, http.StatusGatewayTimeout)
		return
	default:
		http.Error(w, why, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(res)
}

// startRevealFile checks, records, audits and sends one action. The status is
// 202 when the endpoint accepted it.
func (s *Server) startRevealFile(ctx context.Context, who, agentID string, req revealFileRequest) (revealFileResponse, int, string) {
	none := revealFileResponse{}
	host, err := s.store.GetAgentHostname(ctx, agentID)
	if err != nil {
		return none, http.StatusInternalServerError, err.Error()
	}
	if host == "" {
		return none, http.StatusNotFound, "no endpoint with that id is in inventory"
	}
	label, ok := revealFileLabels[req.Action]
	if !ok {
		return none, http.StatusBadRequest, "action must be quarantine, delete, notify, restore or discard"
	}
	f := store.RevealFileAction{ID: idgen.New("act-"), RunID: idgen.New("run-"), AgentID: agentID, Action: req.Action,
		Path: req.Path, SHA256: req.SHA256, RequestedBy: who}
	cmd := proto.AgentCommand{Cmd: proto.CmdRevealFile, RunID: f.RunID, ActionID: f.ID}
	kind := proto.KindRevealFile
	switch req.Action {
	case "restore", "discard":
		kept, err := s.store.GetRevealQuarantined(ctx, agentID, req.FileID)
		if err != nil {
			return none, http.StatusInternalServerError, err.Error()
		}
		if kept == nil {
			return none, http.StatusNotFound, "no such file is in this endpoint's quarantine"
		}
		f.FileID, f.Path, f.SHA256 = kept.FileID, kept.Path, kept.SHA256
	default:
		if req.SHA256 == "" && req.Action != "notify" {
			return none, http.StatusConflict, "this finding does not say which content was found; update the agent to " + revealLevel1Agent + " and scan again"
		}
		if status, why := s.checkRevealFinding(ctx, agentID, req.Path, req.SHA256); status != 0 {
			return none, status, why
		}
	}
	if req.Action == "quarantine" {
		f.FileID = idgen.New("rq-")
	}
	if req.Action == "notify" {
		n := proto.EndUserNotification{ID: f.ID, Kind: "notice", Title: withoutShell(strings.TrimSpace(req.Title)), Body: withoutShell(strings.TrimSpace(req.Message))}
		if n.Title == "" || len(n.Title) > revealMaxTitle || len(n.Body) > revealMaxMessage {
			return none, http.StatusBadRequest, fmt.Sprintf("a notification needs a title of at most %d characters, and its message is at most %d", revealMaxTitle, revealMaxMessage)
		}
		cmd.Cmd, cmd.Notify, kind = "notify_user", &n, "end_user_notification"
	} else {
		levels, err := s.store.RevealLevels(ctx)
		if err != nil {
			return none, http.StatusInternalServerError, err.Error()
		}
		if levels[agentID] < 1 {
			return none, http.StatusUnprocessableEntity, "this endpoint's agent is too old for this; it needs " + revealLevel1Agent
		}
		if (req.Action == "quarantine" || req.Action == "delete") && levels[agentID] < 3 {
			// Such an agent reads 8 MB and then says the file has changed.
			size, err := s.store.RevealFindingSize(ctx, agentID, req.Path, req.SHA256)
			if err != nil {
				return none, http.StatusInternalServerError, err.Error()
			}
			if size > 8<<20 {
				return none, http.StatusUnprocessableEntity, "this endpoint's agent is too old for a file over 8 MB; it needs " + revealLevel3Agent
			}
		}
		cmd.RevealFile = &proto.RevealFileJob{Op: req.Action, ID: f.FileID, SHA256: f.SHA256}
		if req.Action == "quarantine" || req.Action == "delete" {
			cmd.RevealFile.Path = f.Path
		}
	}

	started, err := s.store.StartRevealFileAction(ctx, f, revealFileStale)
	if err != nil {
		return none, http.StatusInternalServerError, err.Error()
	}
	if !started {
		return none, http.StatusConflict, "another action on this file is still running"
	}
	if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{ID: f.RunID, TargetDesc: "device: " + host, AgentCount: 1,
		ScheduleName: label, TriggeredBy: who}); err != nil {
		s.logger.Warn("record reveal file run failed", "error", err)
	}
	if err := s.store.StartAgentAction(ctx, store.AgentAction{ID: f.ID, RunID: f.RunID, AgentID: agentID, Kind: kind,
		Summary: label + ": " + safeTruncate(f.Path, 300), RequestedBy: who}); err != nil {
		s.logger.Warn("record reveal file action failed", "error", err)
	}
	// Audited before it is sent: what was asked for, by whom and on which
	// file is worth recording even if the endpoint never answers.
	detail := map[string]any{"path": f.Path, "sha256": f.SHA256, "run_id": f.RunID}
	if f.FileID != "" {
		detail["file_id"] = f.FileID
	}
	if cmd.Notify != nil {
		detail["title"], detail["message"] = cmd.Notify.Title, cmd.Notify.Body
	}
	severity := "warning"
	if req.Action == "notify" {
		severity = "notice"
	}
	s.audit(ctx, auditEvent{Action: "reveal.file_" + req.Action, Actor: who, Target: host, AgentID: agentID, Severity: severity, Detail: detail})

	res, err := s.sendAgentCommand(ctx, agentID, cmd)
	// The request may be cancelled by now; the record must not be.
	ctx = context.WithoutCancel(ctx)
	fail := func(status int, state, why string) (revealFileResponse, int, string) {
		if _, err := s.store.FinishRevealFileAction(ctx, agentID, f.ID, state, why); err != nil {
			s.logger.Warn("record reveal file outcome failed", "error", err)
		}
		_ = s.store.FinishAgentAction(ctx, agentID, f.ID, "failed", why)
		return none, status, why
	}
	switch {
	case err != nil:
		return fail(http.StatusGatewayTimeout, store.RevealFileNoAnswer, "the endpoint did not respond ("+noReplyReason(err)+"). If it did get the command, its report will follow")
	case !res.OK:
		return fail(http.StatusBadGateway, store.RevealFileFailed, "the endpoint refused: "+res.Error)
	}
	out := revealFileResponse{ID: f.ID, RunID: f.RunID, State: store.RevealFileStarted, Message: res.Output}
	if cmd.Notify != nil {
		// The endpoint has the message; the person's answer closes it.
		// The agent answers "shown" once it has the message, whether or not
		// anybody is signed in to see it.
		out.State, out.Message = store.RevealFileDelivered, "the endpoint has the notification"
		if err := s.store.DeliveredRevealFileAction(ctx, agentID, f.ID); err != nil {
			s.logger.Warn("record reveal notification failed", "error", err)
		}
	}
	return out, http.StatusAccepted, ""
}

// consumeRevealFileResult records what the endpoint says became of the file.
func (s *Server) consumeRevealFileResult(ctx context.Context, res proto.AgentActionResult) error {
	state, status, outcome := store.RevealFileFailed, "failed", "failed"
	if res.OK {
		state, status, outcome = store.RevealFileDone, "succeeded", "ok"
	}
	detail := safeTruncate(strings.TrimSpace(res.Detail), 2000)
	f, err := s.store.FinishRevealFileAction(ctx, res.AgentID, res.ActionID, state, detail)
	if err != nil {
		return err
	}
	if f == nil {
		s.logger.Warn("discarding the result of an unknown reveal file action", "agent_id", res.AgentID, "action_id", res.ActionID)
		return nil
	}
	if err := s.store.FinishAgentAction(ctx, res.AgentID, res.ActionID, status, detail); err != nil {
		return err
	}
	host := firstNonEmptyString(f.Hostname, f.AgentID)
	s.audit(ctx, auditEvent{Action: "reveal.file_result", Actor: "system", Target: host, AgentID: f.AgentID, Severity: "notice", Outcome: outcome,
		Detail: map[string]any{"action": f.Action, "path": f.Path, "detail": detail, "requested_by": f.RequestedBy, "run_id": f.RunID}})
	if !res.OK {
		s.notify(ctx, "warning", "Reveal", revealFileLabels[f.Action]+" failed on "+host, safeTruncate(f.Path+": "+detail, 300), "/reveal#files")
	}
	return nil
}
