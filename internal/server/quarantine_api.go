package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Network quarantine (host isolation): cutting an endpoint off the network
// during an incident while keeping it manageable.
//
// The agent does the work and decides whether it is safe (it rolls the
// rules back if it loses the broker, see internal/agent/quarantine.go).
// The server's part is who may ask, recording why, and keeping one
// current state per endpoint that the console can show: a quarantine that
// silently failed is worse than none, because everybody believes the
// machine is contained.
//
// Like every endpoint action it is recorded as a run with one action, and
// the immediate reply only says the agent started: the outcome arrives as
// an AgentActionResult (consumeQuarantineResult).

// quarantineStale is how long an operation may go unanswered before a new
// one may replace it: an agent that died mid-change must not pin the
// endpoint's state forever. Well beyond the agent's own verification
// window and firewall command timeouts.
const quarantineStale = 10 * time.Minute

// quarantineMaxReason bounds the reason, which goes into the audit log.
const quarantineMaxReason = 1000

// quarantineRequest is the body of POST /api/agents/{id}/quarantine.
type quarantineRequest struct {
	// Reason is why the endpoint is being isolated. Required: it is
	// recorded in the audit log and shown with the endpoint's state.
	Reason string `json:"reason" api:"required"`
	// Allow are exceptions to the isolation, beyond what is always kept
	// (loopback, the broker, DHCP and DNS to the endpoint's resolvers): an
	// address or network, optionally one port (either end of the
	// connection) and protocol. At most 32; a network that covers every
	// address is refused.
	Allow []proto.QuarantineAllow `json:"allow,omitempty"`
}

// quarantineReleaseRequest is the body of POST
// /api/agents/{id}/quarantine/release.
type quarantineReleaseRequest struct {
	// Reason is why the endpoint is being released. Required, and audited.
	Reason string `json:"reason" api:"required"`
}

// quarantineChangeResponse is what the quarantine and release routes
// answer once the endpoint has accepted the command. The outcome comes
// later: read GET /api/agents/{id}/quarantine.
type quarantineChangeResponse struct {
	// State is "quarantining" or "releasing".
	State   string `json:"state"`
	RunID   string `json:"run_id"`
	Message string `json:"message"`
}

// endpointQuarantineResponse is what GET /api/agents/{id}/quarantine
// answers. Quarantine is null for an endpoint never quarantined.
type endpointQuarantineResponse struct {
	Quarantine *store.EndpointQuarantine `json:"quarantine"`
}

// quarantineListResponse is what GET /api/quarantine answers: every
// endpoint that is isolated, changing, or whose last change failed.
type quarantineListResponse struct {
	Endpoints []store.EndpointQuarantine `json:"endpoints"`
}

func (s *Server) handleGetQuarantine(w http.ResponseWriter, r *http.Request) {
	q, err := s.store.GetEndpointQuarantine(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, endpointQuarantineResponse{Quarantine: q})
}

func (s *Server) handleListQuarantine(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListEndpointQuarantines(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, quarantineListResponse{Endpoints: list})
}

func (s *Server) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	var req quarantineRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	reason, msg := quarantineReason(req.Reason)
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	allow, err := proto.NormalizeQuarantineAllow(req.Allow)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.changeQuarantine(w, r, quarantineOp{apply: true, reason: reason, allow: allow})
}

func (s *Server) handleReleaseQuarantine(w http.ResponseWriter, r *http.Request) {
	var req quarantineReleaseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	reason, msg := quarantineReason(req.Reason)
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	s.changeQuarantine(w, r, quarantineOp{reason: reason})
}

func quarantineReason(raw string) (string, string) {
	reason := strings.TrimSpace(raw)
	switch {
	case reason == "":
		return "", "a reason is required"
	case len(reason) > quarantineMaxReason:
		return "", fmt.Sprintf("the reason is longer than %d characters", quarantineMaxReason)
	}
	return reason, ""
}

type quarantineOp struct {
	apply  bool
	reason string
	allow  []proto.QuarantineAllow
	// via says how it was asked for when that is not the endpoint's own
	// route ("bulk", "playbook <name>"); it goes into the audit detail.
	via string
}

// changeQuarantine is the single-endpoint route's side of
// startQuarantineChange: the endpoint in the URL, the signed-in caller.
func (s *Server) changeQuarantine(w http.ResponseWriter, r *http.Request, op quarantineOp) {
	// The endpoint does it whether or not the page is still open.
	res := s.startQuarantineChange(context.WithoutCancel(r.Context()), auth.CurrentUser(r.Context()).Username, r.PathValue("id"), op, "")
	// Spelled out per status rather than http.Error(w, res.Error,
	// res.Status), so the API reference's drift check can read which
	// statuses this route answers with.
	switch res.Status {
	case http.StatusAccepted:
	case http.StatusNotFound:
		http.Error(w, res.Error, http.StatusNotFound)
		return
	case http.StatusConflict:
		http.Error(w, res.Error, http.StatusConflict)
		return
	case http.StatusUnprocessableEntity:
		http.Error(w, res.Error, http.StatusUnprocessableEntity)
		return
	case http.StatusBadGateway:
		http.Error(w, res.Error, http.StatusBadGateway)
		return
	case http.StatusGatewayTimeout:
		http.Error(w, res.Error, http.StatusGatewayTimeout)
		return
	default:
		http.Error(w, res.Error, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(quarantineChangeResponse{State: res.State, RunID: res.RunID, Message: res.Message})
}

// quarantineStart is what starting one endpoint's change came to. Status
// is the HTTP status the single-endpoint route answers with: 202 when the
// endpoint accepted the command, otherwise why not in Error.
type quarantineStart struct {
	Status  int
	State   string
	RunID   string
	Message string
	Error   string
}

// startQuarantineChange records the operation, audits it, sends it, and
// reads the agent's immediate answer: started, refused, unsupported, or
// nothing. Every way of quarantining (one endpoint, several, a playbook
// step) comes through here, so the state machine, the audit-before-send
// and the old-agent handling are the same for all of them.
//
// runID "" records a run of its own; a caller that already has a run (a
// playbook) passes it so the action is listed under that run.
func (s *Server) startQuarantineChange(ctx context.Context, who, agentID string, op quarantineOp, runID string) quarantineStart {
	hostname, err := s.store.GetAgentHostname(ctx, agentID)
	if err != nil {
		return quarantineStart{Status: http.StatusInternalServerError, Error: err.Error()}
	}
	if hostname == "" {
		return quarantineStart{Status: http.StatusNotFound, Error: "no endpoint with that id is in inventory"}
	}

	state, from, cmdName, label, auditAction := store.QuarantineReleasing,
		[]string{store.QuarantineQuarantined, store.QuarantineFailed, store.QuarantineReleaseFailed},
		proto.CmdQuarantineRelease, "Release quarantine", "threats.quarantine_release"
	if op.apply {
		// Not from quarantined (release first: changing exceptions on an
		// isolated machine is a release and a new quarantine, each with
		// its reason) nor release_failed (the machine is still isolated).
		state, from, cmdName, label, auditAction = store.QuarantineQuarantining,
			[]string{store.QuarantineReleased, store.QuarantineFailed, store.QuarantineUnsupported},
			proto.CmdQuarantine, "Quarantine", "threats.quarantine"
	}
	ownRun := runID == ""
	if ownRun {
		runID = idgen.New("run-")
	}
	actionID := idgen.New("act-")
	ok, err := s.store.BeginEndpointQuarantine(ctx, store.EndpointQuarantine{
		AgentID: agentID, State: state, Reason: op.reason, RequestedBy: who, Allow: op.allow,
		RunID: runID, ActionID: actionID,
	}, from, quarantineStale)
	if err != nil {
		return quarantineStart{Status: http.StatusInternalServerError, Error: err.Error()}
	}
	if !ok {
		cur, _ := s.store.GetEndpointQuarantine(ctx, agentID)
		return quarantineStart{Status: http.StatusConflict, Error: quarantineConflict(op.apply, cur)}
	}
	if ownRun {
		if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{
			ID: runID, TargetDesc: "device: " + hostname, AgentCount: 1, ScheduleName: label, TriggeredBy: who,
		}); err != nil {
			s.logger.Warn("record quarantine run failed", "error", err)
		}
	}
	if err := s.store.StartAgentAction(ctx, store.AgentAction{
		ID: actionID, RunID: runID, AgentID: agentID, Kind: proto.KindQuarantine,
		Summary: label + ": " + safeTruncate(op.reason, 200), RequestedBy: who,
	}); err != nil {
		s.logger.Warn("record quarantine action failed", "error", err)
	}
	// Audited before it is sent, as Direct Connect and live response are:
	// what was asked for, by whom and why is worth recording even if the
	// endpoint never answers.
	detail := map[string]any{"reason": op.reason, "run_id": runID}
	if op.apply {
		detail["allow"] = op.allow
	}
	if op.via != "" {
		detail["via"] = op.via
	}
	s.audit(ctx, auditEvent{Action: auditAction, Actor: who, Target: hostname, AgentID: agentID, Severity: "warning", Detail: detail})

	cmd := proto.AgentCommand{Cmd: cmdName, RunID: runID, ActionID: actionID}
	if op.apply {
		cmd.Quarantine = &proto.QuarantineSpec{Allow: op.allow}
	}
	res, err := s.sendAgentCommand(ctx, agentID, cmd)
	failState := store.QuarantineReleaseFailed
	if op.apply {
		failState = store.QuarantineFailed
	}
	// fail records an outcome known from the immediate reply; there will
	// be no AgentActionResult for it.
	fail := func(status int, state, why string) quarantineStart {
		_, _ = s.store.FinishEndpointQuarantine(context.WithoutCancel(ctx), agentID, actionID, state, why, "", nil)
		_ = s.store.FinishAgentAction(context.WithoutCancel(ctx), agentID, actionID, "failed", why)
		return quarantineStart{Status: status, State: state, RunID: runID, Error: why}
	}
	switch {
	case err != nil:
		why := "the endpoint did not respond (" + err.Error() + ")"
		if op.apply {
			why += "; it was not quarantined"
		} else {
			why += "; it may still be quarantined"
		}
		return fail(http.StatusGatewayTimeout, failState, why)
	case !res.OK && (res.Error == "unknown command: "+cmdName):
		// An agent from before quarantine existed. Said plainly, so it is
		// not mistaken for a machine that tried and failed.
		return fail(http.StatusUnprocessableEntity, store.QuarantineUnsupported, "network quarantine is unsupported by this agent version; update the agent")
	case !res.OK && strings.HasPrefix(res.Error, proto.QuarantineUnsupported):
		return fail(http.StatusUnprocessableEntity, store.QuarantineUnsupported, res.Error)
	case !res.OK:
		return fail(http.StatusBadGateway, failState, "the endpoint refused: "+res.Error)
	}
	s.logger.Warn("quarantine change started", "host", hostname, "op", cmdName, "by", who)
	return quarantineStart{Status: http.StatusAccepted, State: state, RunID: runID, Message: res.Output}
}

// quarantineConflict says why a change cannot start now.
func quarantineConflict(apply bool, cur *store.EndpointQuarantine) string {
	state := store.QuarantineReleased
	if cur != nil {
		state = cur.State
	}
	switch {
	case state == store.QuarantineQuarantining || state == store.QuarantineReleasing:
		return "a quarantine change is already in progress on this endpoint"
	case apply && state == store.QuarantineQuarantined:
		return "this endpoint is already quarantined; release it first to change its exceptions"
	case apply && state == store.QuarantineReleaseFailed:
		return "releasing this endpoint failed and it may still be isolated; release it again"
	case !apply:
		return "this endpoint is not quarantined"
	}
	return "this endpoint's quarantine is " + state
}

// sendAgentCommand sends one command and reads the immediate reply.
func (s *Server) sendAgentCommand(ctx context.Context, agentID string, cmd proto.AgentCommand) (proto.AgentCommandResult, error) {
	payload, err := json.Marshal(cmd)
	if err != nil {
		return proto.AgentCommandResult{}, err
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var data []byte
	if s.agentRequest != nil {
		data, err = s.agentRequest(rctx, bnats.Cmd(agentID), payload)
	} else if s.nc == nil {
		err = fmt.Errorf("the server is not connected to the broker")
	} else {
		msg, rerr := s.nc.RequestWithContext(rctx, bnats.Cmd(agentID), payload)
		if rerr == nil {
			data = msg.Data
		}
		err = rerr
	}
	if err != nil {
		return proto.AgentCommandResult{}, err
	}
	var res proto.AgentCommandResult
	if err := json.Unmarshal(data, &res); err != nil {
		return proto.AgentCommandResult{}, fmt.Errorf("malformed response: %w", err)
	}
	return res, nil
}

// consumeQuarantineResult records the outcome the agent reported, on the
// endpoint's state and on the action. A result for an operation that has
// since been superseded changes neither the state nor anybody's view of it.
func (s *Server) consumeQuarantineResult(ctx context.Context, res proto.AgentActionResult) error {
	rep := proto.QuarantineReport{Op: "apply", Active: res.OK}
	if res.Quarantine != nil {
		rep = *res.Quarantine
	}
	var state string
	switch {
	case rep.Unsupported:
		state = store.QuarantineUnsupported
	case rep.Op == "release" && res.OK:
		state = store.QuarantineReleased
	case rep.Op == "release":
		state = store.QuarantineReleaseFailed
	case res.OK && rep.Active:
		state = store.QuarantineQuarantined
	case rep.Active:
		// The apply failed and so did undoing it: the machine may be cut
		// off in ways nobody chose. Shown as a failed release, which is
		// what it needs next.
		state = store.QuarantineReleaseFailed
	default:
		state = store.QuarantineFailed
	}
	detail := safeTruncate(strings.TrimSpace(res.Detail), 2000)
	updated, err := s.store.FinishEndpointQuarantine(ctx, res.AgentID, res.ActionID, state, detail, rep.Backend, rep.Kept)
	if err != nil {
		return err
	}
	// A re-apply at boot reports against the action that applied it, which
	// was closed long ago; it moves the state only.
	if rep.Op != "reapply" {
		status := "failed"
		if res.OK {
			status = "succeeded"
		}
		if err := s.store.FinishAgentAction(ctx, res.AgentID, res.ActionID, status, detail); err != nil {
			return err
		}
	}
	if !updated {
		s.logger.Info("quarantine result for a superseded operation", "agent_id", res.AgentID, "action_id", res.ActionID, "op", rep.Op)
		return nil
	}
	if state != store.QuarantineQuarantined && state != store.QuarantineReleased {
		host, _ := s.store.GetAgentHostname(ctx, res.AgentID)
		if host == "" {
			host = res.AgentID
		}
		title := map[string]string{
			store.QuarantineFailed:        "Quarantine failed: " + host + " is not isolated",
			store.QuarantineReleaseFailed: "Quarantine release failed: " + host + " may still be isolated",
			store.QuarantineUnsupported:   "Quarantine unsupported on " + host,
		}[state]
		s.notify(ctx, "warning", "Threat Response", title, safeTruncate(detail, 300), "/endpoint/"+res.AgentID)
	}
	s.logger.Info("quarantine result recorded", "agent_id", res.AgentID, "action_id", res.ActionID, "op", rep.Op, "state", state)
	return nil
}

// quarantineBulkMax bounds one bulk request. Isolating more endpoints than
// this at once is an incident plan, not a click, and each one waits for
// its endpoint's answer.
const quarantineBulkMax = 200

// quarantineBulkParallel is how many endpoints are asked at once. Each
// request waits for its endpoint's immediate answer, so a serial walk of
// a hundred slow endpoints would outlive the browser's patience.
const quarantineBulkParallel = 8

// quarantineBulkRequest is the body of POST /api/quarantine/bulk.
type quarantineBulkRequest struct {
	// AgentIDs are the endpoints to change, named explicitly: a bulk
	// quarantine never means "every endpoint". At most 200.
	AgentIDs []string `json:"agent_ids" api:"required"`
	// Action is "quarantine" or "release".
	Action string `json:"action" api:"required"`
	// Reason is recorded in the audit log for every endpoint. Required.
	Reason string `json:"reason" api:"required"`
	// Allow are exceptions to the isolation, as for one endpoint. Only
	// with action "quarantine".
	Allow []proto.QuarantineAllow `json:"allow,omitempty"`
}

// quarantineBulkResult is one endpoint's part of a bulk change.
type quarantineBulkResult struct {
	AgentID string `json:"agent_id"`
	// OK means the endpoint accepted the command; the outcome arrives
	// later, as for one endpoint.
	OK    bool   `json:"ok"`
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
}

// quarantineBulkResponse is what POST /api/quarantine/bulk answers: one
// result per endpoint, in the order asked, and the run they are listed
// under.
type quarantineBulkResponse struct {
	RunID   string                 `json:"run_id"`
	Started int                    `json:"started"`
	Failed  int                    `json:"failed"`
	Results []quarantineBulkResult `json:"results"`
}

// bodyAgentsRequired: exactly the endpoints named in the body, and never
// the fleet when there are none.
func bodyAgentsRequired(field string) func(*Server, *http.Request, []byte) (endpointAction, error) {
	return func(_ *Server, r *http.Request, body []byte) (endpointAction, error) {
		ids := bodyStrings(body, field)
		if len(ids) == 0 {
			return endpointAction{}, httpError{http.StatusBadRequest, "name the endpoints in " + field}
		}
		return endpointAction{Explicit: ids, Summary: r.Method + " " + r.URL.Path}, nil
	}
}

// handleBulkQuarantine quarantines or releases several named endpoints
// with one reason. The route gate has already checked every one of them
// against the caller's management rights, the live-response action group
// and approval policies, as it does for one endpoint.
func (s *Server) handleBulkQuarantine(w http.ResponseWriter, r *http.Request) {
	var req quarantineBulkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	var op quarantineOp
	switch req.Action {
	case "quarantine":
		op.apply = true
	case "release":
		if len(req.Allow) > 0 {
			http.Error(w, "exceptions only apply when quarantining", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, `action must be "quarantine" or "release"`, http.StatusBadRequest)
		return
	}
	reason, msg := quarantineReason(req.Reason)
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	op.reason, op.via = reason, "bulk"
	if op.apply {
		allow, err := proto.NormalizeQuarantineAllow(req.Allow)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		op.allow = allow
	}
	ids := make([]string, 0, len(req.AgentIDs))
	seen := map[string]bool{}
	for _, id := range req.AgentIDs {
		if id = strings.TrimSpace(id); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	switch {
	case len(ids) == 0:
		http.Error(w, "name at least one endpoint", http.StatusBadRequest)
		return
	case len(ids) > quarantineBulkMax:
		http.Error(w, fmt.Sprintf("at most %d endpoints at once", quarantineBulkMax), http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	who := auth.CurrentUser(ctx).Username
	label := "Release quarantine"
	if op.apply {
		label = "Quarantine"
	}
	runID := idgen.New("run-")
	if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{
		ID: runID, TargetDesc: fmt.Sprintf("%d endpoint(s)", len(ids)), AgentCount: len(ids), ScheduleName: label, TriggeredBy: who,
	}); err != nil {
		s.logger.Warn("record bulk quarantine run failed", "error", err)
	}
	results := make([]quarantineBulkResult, len(ids))
	sem := make(chan struct{}, quarantineBulkParallel)
	done := make(chan struct{})
	for i, id := range ids {
		go func() {
			sem <- struct{}{}
			defer func() { <-sem; done <- struct{}{} }()
			// The caller leaving must not abandon half the fleet between
			// "recorded" and "sent": finish what was started.
			res := s.startQuarantineChange(context.WithoutCancel(ctx), who, id, op, runID)
			results[i] = quarantineBulkResult{AgentID: id, OK: res.Status == http.StatusAccepted, State: res.State, Error: res.Error}
		}()
	}
	for range ids {
		<-done
	}
	out := quarantineBulkResponse{RunID: runID, Results: results}
	for _, r := range results {
		if r.OK {
			out.Started++
		} else {
			out.Failed++
		}
	}
	writeJSONResponse(w, out)
}
