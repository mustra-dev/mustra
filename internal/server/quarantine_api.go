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
}

// changeQuarantine records the operation, audits it, sends it, and reads
// the agent's immediate answer: started, refused, unsupported, or nothing.
func (s *Server) changeQuarantine(w http.ResponseWriter, r *http.Request, op quarantineOp) {
	ctx := r.Context()
	agentID := r.PathValue("id")
	hostname, err := s.store.GetAgentHostname(ctx, agentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if hostname == "" {
		http.Error(w, "no endpoint with that id is in inventory", http.StatusNotFound)
		return
	}
	who := auth.CurrentUser(ctx).Username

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
	runID, actionID := idgen.New("run-"), idgen.New("act-")
	ok, err := s.store.BeginEndpointQuarantine(ctx, store.EndpointQuarantine{
		AgentID: agentID, State: state, Reason: op.reason, RequestedBy: who, Allow: op.allow,
		RunID: runID, ActionID: actionID,
	}, from, quarantineStale)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		cur, _ := s.store.GetEndpointQuarantine(ctx, agentID)
		http.Error(w, quarantineConflict(op.apply, cur), http.StatusConflict)
		return
	}
	if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{
		ID: runID, TargetDesc: "device: " + hostname, AgentCount: 1, ScheduleName: label, TriggeredBy: who,
	}); err != nil {
		s.logger.Warn("record quarantine run failed", "error", err)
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
	fail := func(state, why string) string {
		_, _ = s.store.FinishEndpointQuarantine(context.WithoutCancel(ctx), agentID, actionID, state, why, "", nil)
		_ = s.store.FinishAgentAction(context.WithoutCancel(ctx), agentID, actionID, "failed", why)
		return why
	}
	switch {
	case err != nil:
		why := "the endpoint did not respond (" + err.Error() + ")"
		if op.apply {
			why += "; it was not quarantined"
		} else {
			why += "; it may still be quarantined"
		}
		http.Error(w, fail(failState, why), http.StatusGatewayTimeout)
		return
	case !res.OK && (res.Error == "unknown command: "+cmdName):
		// An agent from before quarantine existed. Said plainly, so it is
		// not mistaken for a machine that tried and failed.
		http.Error(w, fail(store.QuarantineUnsupported, "network quarantine is unsupported by this agent version; update the agent"), http.StatusUnprocessableEntity)
		return
	case !res.OK && strings.HasPrefix(res.Error, proto.QuarantineUnsupported):
		http.Error(w, fail(store.QuarantineUnsupported, res.Error), http.StatusUnprocessableEntity)
		return
	case !res.OK:
		http.Error(w, fail(failState, "the endpoint refused: "+res.Error), http.StatusBadGateway)
		return
	}
	s.logger.Warn("quarantine change started", "host", hostname, "op", cmdName, "by", who)
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(quarantineChangeResponse{State: state, RunID: runID, Message: res.Output})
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
