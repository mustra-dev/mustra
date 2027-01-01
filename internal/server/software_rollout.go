package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Software deployments through a rollout plan, as a kind of ring rollout.
//
// Unlike a patch rollout, the whole deployment is one run, and its target is
// fixed when it starts: those are the endpoints the request was authorized
// (and perhaps approved) for. Each ring only ever narrows that list, to the
// endpoints the package still applies to and the author may still act on.
//
// A ring is saved as started before anything is sent, and sending is
// idempotent, so a server that stops at any point neither repeats an
// endpoint nor skips one:
//
//   - A published package's jobs are all recorded up front, held. Starting a
//     ring releases its members' jobs to the ordinary deploy queue.
//   - A command package has no queue: the server sends each command and waits
//     for the reply. The endpoint's action row, under an ID derived from the
//     run and the endpoint, is written first and is what says it was sent.

// softwareRingDeadline bounds how long a ring may wait for its results, as
// for patching: a day for maintenance windows and offline endpoints, plus
// the time after which a run counts as stalled.
const softwareRingDeadline = patchRingDeadline

// orphanedHeldAfter is how old a run with held jobs and no open rollout
// must be before its jobs are cancelled.
const orphanedHeldAfter = 5 * time.Minute

// softwareRolloutParams describes the deployment, and is shown by the API:
// no parameter values here.
type softwareRolloutParams struct {
	RunID       string `json:"run_id"`
	PackageID   string `json:"package_id"`
	PackageName string `json:"package_name"`
	Operation   string `json:"operation"`
	// RevisionID is empty for a command package.
	RevisionID      string `json:"revision_id,omitempty"`
	RequestedBy     string `json:"requested_by"`
	OverrideWindows bool   `json:"override_windows,omitempty"`
	// ExpireSeconds is how long after a ring starts a command package is
	// still sent to its endpoints; 0 is until the ring's deadline. A published
	// package's jobs carry their own.
	ExpireSeconds int `json:"expire_seconds,omitempty"`
	// NotifyMessageID is the end-user notification each ring's endpoints are
	// shown as the ring starts.
	NotifyMessageID string `json:"notify_message_id,omitempty"`
}

// softwareRolloutPayload is what the API does not show.
type softwareRolloutPayload struct {
	AgentIDs []string `json:"agent_ids"`
	// TokenID is the API token that asked, if one did: later rings run with
	// that token's authority, and stop when it is revoked.
	TokenID string `json:"token_id,omitempty"`
	// Package is a command package as it was when the rollout started, with
	// its $(parameters) still in place, so every ring runs the same command.
	Package *store.SoftwarePackage `json:"package,omitempty"`
	// Values are the caller's parameter values, sealed by the vault, or
	// valuesInMemory.
	Values string `json:"values,omitempty"`
}

// valuesInMemory marks parameter values a server without an encryption key
// would only have been able to store in the clear. They stay in memory, and
// a restart halts the rollout rather than running it with the defaults.
const valuesInMemory = "memory"

func rolloutValuesAAD(runID string) string { return "ring_rollout/parameters/" + runID }

func softwareParams(r *store.RingRollout) softwareRolloutParams {
	var p softwareRolloutParams
	_ = json.Unmarshal(r.Params, &p)
	return p
}

func (s *Server) softwarePayload(ctx context.Context, id string) (softwareRolloutPayload, error) {
	var pl softwareRolloutPayload
	raw, err := s.store.RingRolloutPayload(ctx, id)
	if err != nil {
		return pl, err
	}
	return pl, json.Unmarshal(raw, &pl)
}

// startSoftwareRollout starts a deployment that has already been authorized
// and recorded as run p.RunID. row says what it belongs to: its name, its
// author, whose authority every ring is checked against, and for a schedule's
// firing the schedule. pkg is set for a command package only.
func (s *Server) startSoftwareRollout(ctx context.Context, p softwareRolloutParams, plan store.DeploymentPlan, row store.RingRollout, agentIDs []string, pkg *store.SoftwarePackage, values map[string]string) (*store.RingRollout, error) {
	pl := softwareRolloutPayload{AgentIDs: agentIDs, Package: pkg}
	if t, ok := auth.Token(ctx); ok {
		pl.TokenID = t.ID
	}
	if pkg != nil && len(values) > 0 {
		if s.vault == nil {
			pl.Values = valuesInMemory
			s.rolloutValues.Store(p.RunID, values)
		} else {
			raw, err := json.Marshal(values)
			if err != nil {
				return nil, err
			}
			if pl.Values, err = sealWith(s.vault, rolloutValuesAAD(p.RunID), string(raw)); err != nil {
				return nil, err
			}
		}
	}
	params, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(pl)
	if err != nil {
		return nil, err
	}
	row.Kind, row.Params, row.Payload = "software", params, payload
	return s.startRolloutRow(ctx, row, plan)
}

// softwareRolloutValues returns the caller's parameter values, or a reason
// the rollout cannot go on without them.
func (s *Server) softwareRolloutValues(p softwareRolloutParams, pl softwareRolloutPayload) (map[string]string, string) {
	switch pl.Values {
	case "":
		return nil, ""
	case valuesInMemory:
		if v, ok := s.rolloutValues.Load(p.RunID); ok {
			return v.(map[string]string), ""
		}
		return nil, "its parameter values were lost when the server restarted, because this server has no credential encryption key to store them with; abort it and deploy again"
	}
	raw, err := openWith(s.vault, rolloutValuesAAD(p.RunID), pl.Values)
	var values map[string]string
	if err == nil {
		err = json.Unmarshal([]byte(raw), &values)
	}
	if err != nil {
		return nil, "its stored parameter values cannot be read: " + err.Error()
	}
	return values, ""
}

// softwareRolloutScope is what a ring may be started with now.
type softwareRolloutScope struct {
	author context.Context
	// rules is the package to judge applicability by: the deployment's own
	// revision or commands, with the package's current computer groups.
	rules store.SoftwarePackage
}

// checkSoftwareRollout re-checks, before anything more is sent, what was
// checked when the deployment was asked for: that the author still has the
// authority for it, and that the package is still there to deploy. A
// non-empty halt says what no longer holds.
func (s *Server) checkSoftwareRollout(ctx context.Context, r *store.RingRollout, pl softwareRolloutPayload) (scope softwareRolloutScope, halt string, err error) {
	p := softwareParams(r)
	// Not from ctx: a step can run inside the request of whoever resumed
	// the rollout, and an API token on that context would be taken for the
	// author's.
	if pl.TokenID != "" {
		actx, terr := s.auth.TokenContext(context.Background(), pl.TokenID)
		if terr != nil && !errors.Is(terr, auth.ErrTokenNotLive) {
			return scope, "", terr
		}
		if terr != nil {
			return scope, "the API token that started it can no longer act: " + terr.Error(), nil
		}
		scope.author = actx
	} else {
		actx, ok, err := s.endpointActionAuthor(context.Background(), r.CreatedBy)
		if err != nil {
			return scope, "", err
		}
		if !ok {
			return scope, "the rollout's author no longer exists or is inactive", nil
		}
		scope.author = actx
	}
	if perm, err := s.missingDeployPermission(scope.author, p.OverrideWindows); err != nil {
		return scope, "", err
	} else if perm != "" {
		return scope, "the rollout's author no longer has the " + perm + " permission", nil
	}
	pkg, err := s.store.GetSoftwarePackage(ctx, p.PackageID)
	if err != nil {
		return scope, "", err
	}
	if pkg == nil {
		return scope, "the package was deleted", nil
	}
	if ok, err := s.contentAllowed(scope.author, "packages", p.PackageID); err != nil {
		return scope, "", err
	} else if !ok {
		return scope, "the package is no longer in a content set the rollout's author holds", nil
	}
	if p.RevisionID == "" {
		if pl.Package == nil {
			return scope, "the package it was deploying is no longer recorded", nil
		}
		if _, why := s.softwareRolloutValues(p, pl); why != "" {
			return scope, why, nil
		}
		if !pkg.Enabled {
			return scope, "the package is disabled", nil
		}
		scope.rules = *pl.Package
		scope.rules.GroupIDs = pkg.GroupIDs
		return scope, "", nil
	}
	rev, err := s.store.GetDeployRevision(ctx, p.RevisionID)
	switch {
	case err != nil:
		return scope, "", err
	case rev == nil:
		return scope, "the package version it was deploying was deleted", nil
	case rev.Retired:
		return scope, "the package version it was deploying was retired", nil
	// A draft under test belongs to a package that may never have been
	// published, and so enabled.
	case rev.Published && !pkg.Enabled:
		return scope, "the package is disabled", nil
	}
	scope.rules = *pkg
	scope.rules.DeployDefinition = &rev.Definition
	return scope, "", nil
}

// missingDeployPermission is the permission a deployment needs that the
// person on author's context does not have, "" when nothing is missing.
func (s *Server) missingDeployPermission(author context.Context, overrideWindows bool) (string, error) {
	need := []string{auth.PermDeployManage}
	if overrideWindows {
		need = append(need, auth.PermDeployOverride)
	}
	for _, perm := range need {
		if ok, err := s.auth.HasPermission(author, auth.CurrentUser(author), perm); err != nil {
			return "", err
		} else if !ok {
			return perm, nil
		}
	}
	return "", nil
}

type softwareRingDriver struct{ s *Server }

// targets is the deployment's own list of endpoints, less those the package
// no longer applies to and those out of its author's reach. An endpoint an
// earlier ring took stays in the list whatever its state: having the package
// now is the point, and a percentage is a share of the whole target.
func (d softwareRingDriver) targets(ctx context.Context, r *store.RingRollout) ([]string, string, error) {
	s := d.s
	pl, err := s.softwarePayload(ctx, r.ID)
	if err != nil {
		return nil, "", err
	}
	scope, halt, err := s.checkSoftwareRollout(ctx, r, pl)
	if err != nil || halt != "" {
		return nil, halt, err
	}
	rows, _, err := s.applicability(ctx, scope.rules)
	if err != nil {
		return nil, "", err
	}
	operation := softwareParams(r).Operation
	eligible := map[string]bool{}
	for _, row := range rows {
		if operationApplies(scope.rules, operation, row.State) && hasCommandFor(scope.rules, row.OS, operation) {
			eligible[row.AgentID] = true
		}
	}
	taken := assignedBefore(r, len(r.Rings))
	var open []string
	for _, id := range pl.AgentIDs {
		if eligible[id] && !taken[id] {
			open = append(open, id)
		}
	}
	allowed, _, err := s.narrowTargets(scope.author, "deploy", open)
	if err != nil {
		return nil, "", err
	}
	ids := append([]string{}, allowed...)
	for id := range taken {
		ids = append(ids, id)
	}
	return ids, "", nil
}

func (d softwareRingDriver) groupMembers(ctx context.Context, groupID string) (map[string]bool, bool, error) {
	return d.s.rolloutGroupMembers(ctx, groupID)
}

// startRing sends nothing: the ring goes out in afterSave, once the rollout
// says which endpoints it took.
func (d softwareRingDriver) startRing(_ context.Context, r *store.RingRollout, _ int) (string, error) {
	return softwareParams(r).RunID, nil
}

// afterSave sends a ring that has just started, and closes the run of a
// rollout that has just ended. If the server stops before either, the next
// ringOutcome and the held-job sweep do the same.
func (d softwareRingDriver) afterSave(ctx context.Context, r *store.RingRollout, events []rolloutEvent) {
	for _, e := range events {
		if e.Kind != "ring_started" {
			continue
		}
		p := softwareParams(r)
		d.s.sendDeployNotice(ctx, p.NotifyMessageID, r.Rings[e.Ring].AgentIDs, p.RequestedBy, r.SourceName)
		if p.RevisionID == "" {
			d.s.sendCommandRing(r, e.Ring)
		} else if err := d.s.store.ReleaseDeployJobs(ctx, r.Rings[e.Ring].RunID, r.Rings[e.Ring].AgentIDs); err != nil {
			d.s.logger.Warn("release a ring's deploy jobs failed; retrying next tick", "rollout", r.ID, "error", err)
		}
	}
	if r.Status == "completed" || r.Status == "aborted" {
		d.s.closeSoftwareRollout(ctx, r, "No ring of the rollout plan took this endpoint")
	}
}

func (d softwareRingDriver) ringOutcome(ctx context.Context, r *store.RingRollout, i int, now time.Time) (store.RingOutcome, bool, error) {
	s := d.s
	ring := &r.Rings[i]
	expired := ring.StartedAt != nil && now.Sub(*ring.StartedAt) > softwareRingDeadline
	if softwareParams(r).RevisionID != "" {
		if ring.State == "running" {
			if err := s.store.ReleaseDeployJobs(ctx, ring.RunID, ring.AgentIDs); err != nil {
				return ring.Outcome, false, err
			}
		}
		actions, err := s.store.SoftwareActionsForRun(ctx, ring.RunID)
		if err != nil {
			return ring.Outcome, false, err
		}
		out, complete := softwareRingOutcome(ring.AgentIDs, actions, 0, expired)
		return out, complete, nil
	}
	return s.commandRingOutcome(ctx, r, i, expired)
}

// softwareRingOutcome sorts a ring's actions into the outcome buckets.
// An expired job is one the endpoint never picked up, so it is no response
// rather than a failure of the package. unsent are members of a command ring
// that are still to be sent to.
func softwareRingOutcome(members []string, actions map[string]store.AgentAction, unsent int, expired bool) (store.RingOutcome, bool) {
	counts := map[string]int{"pending": unsent}
	for _, id := range members {
		switch a, ok := actions[id]; {
		case !ok:
		case a.Status == "expired":
			counts["no_response"]++
		default:
			counts[a.Status]++
		}
	}
	return patchRingOutcome(len(members), counts, 0, expired)
}

// stop holds a command ring that still has endpoints to send to when the
// deployment is no longer allowed. A ring yet to start is checked by targets.
func (d softwareRingDriver) stop(ctx context.Context, r *store.RingRollout) (string, string, error) {
	if softwareParams(r).RevisionID != "" || r.CurrentRing >= len(r.Rings) || r.Rings[r.CurrentRing].State != "running" {
		return "", "", nil
	}
	ring := r.Rings[r.CurrentRing]
	actions, err := d.s.store.SoftwareActionsForRun(ctx, ring.RunID)
	if err != nil {
		return "", "", err
	}
	unsent, err := d.s.unsentMembers(ctx, ring.AgentIDs, actions)
	if err != nil || len(unsent) == 0 {
		return "", "", err
	}
	pl, err := d.s.softwarePayload(ctx, r.ID)
	if err != nil {
		return "", "", err
	}
	_, halt, err := d.s.checkSoftwareRollout(ctx, r, pl)
	return halt, "", err
}

func (d softwareRingDriver) finish(context.Context, *store.RingRollout) error { return nil }

// closeSoftwareRollout ends the run of a rollout that is over: jobs still
// held will never be released.
func (s *Server) closeSoftwareRollout(ctx context.Context, r *store.RingRollout, detail string) {
	runID := softwareParams(r).RunID
	if err := s.store.CancelHeldDeployJobs(ctx, runID, detail); err != nil {
		s.logger.Warn("cancel a finished rollout's held jobs failed", "rollout", r.ID, "error", err)
	}
	if err := s.store.ClearRingRolloutPayload(ctx, r.ID); err != nil {
		s.logger.Warn("clear a finished rollout's payload failed", "rollout", r.ID, "error", err)
	}
	s.rolloutValues.Delete(runID)
	s.notifyRunFinished(ctx, runID)
}

// sweepOrphanedHeldJobs cancels jobs held for a rollout that will never
// release them, which would otherwise wait for ever.
func (s *Server) sweepOrphanedHeldJobs(ctx context.Context) {
	runs, err := s.store.OrphanedHeldRuns(ctx, time.Now().Add(-orphanedHeldAfter))
	if err != nil {
		s.logger.Warn("look for orphaned held deploy jobs failed", "error", err)
		return
	}
	for _, runID := range runs {
		if err := s.store.CancelHeldDeployJobs(ctx, runID, "Its staged rollout ended before this endpoint was released"); err != nil {
			s.logger.Warn("cancel orphaned held deploy jobs failed", "run_id", runID, "error", err)
			continue
		}
		s.logger.Info("cancelled deploy jobs held for a rollout that is over", "run_id", runID)
		s.notifyRunFinished(ctx, runID)
	}
}

// --- command packages --------------------------------------------------------

// commandActionID is the action of one endpoint in one run. Deriving it is
// what makes a second send of the same command impossible: the row is
// already there.
func commandActionID(runID, agentID string) string {
	sum := sha256.Sum256([]byte(runID + "\x00" + agentID))
	return "act-" + hex.EncodeToString(sum[:16])
}

// unsentMembers are the members with no action in the run yet. An endpoint
// removed from the inventory cannot be sent anything and is left out, so it
// counts as no response.
func (s *Server) unsentMembers(ctx context.Context, members []string, actions map[string]store.AgentAction) ([]store.AgentRecord, error) {
	missing := map[string]bool{}
	for _, id := range members {
		if _, ok := actions[id]; !ok {
			missing[id] = true
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	var out []store.AgentRecord
	for _, a := range agents {
		if missing[a.AgentID] {
			out = append(out, a)
		}
	}
	return out, nil
}

func commandRingGuard(rolloutID string) string { return "software-ring:" + rolloutID }

// commandRingOutcome reads a command ring's results and sends to whoever
// has not been sent to: an endpoint whose maintenance window was closed, or
// one the server had not reached when it last stopped.
func (s *Server) commandRingOutcome(ctx context.Context, r *store.RingRollout, i int, expired bool) (store.RingOutcome, bool, error) {
	ring := &r.Rings[i]
	// Holding the guard means nothing in this process is sending the ring.
	idle := s.runs.claim(commandRingGuard(r.ID))
	if idle {
		defer func() {
			if idle {
				s.runs.release(commandRingGuard(r.ID))
			}
		}()
	}
	actions, err := s.store.SoftwareActionsForRun(ctx, ring.RunID)
	if err != nil {
		return ring.Outcome, false, err
	}
	unsent, err := s.unsentMembers(ctx, ring.AgentIDs, actions)
	if err != nil {
		return ring.Outcome, false, err
	}
	if !idle {
		// Every send is bounded by the package's timeout, so the deadline
		// can wait for the sender to be done.
		out, _ := softwareRingOutcome(ring.AgentIDs, actions, len(unsent), false)
		return out, false, nil
	}
	for _, id := range ring.AgentIDs {
		a, ok := actions[id]
		if !ok || a.Status != "started" {
			continue
		}
		// Sent by a server that stopped before the reply came. Sending it
		// again could run the command twice.
		if err := s.store.FinishAgentAction(ctx, id, a.ID, "no_response",
			"The server restarted before this endpoint's result came back. The command may have run; it was not sent again."); err != nil {
			return ring.Outcome, false, err
		}
		a.Status = "no_response"
		actions[id] = a
	}
	waiting := 0
	if ring.State == "running" {
		ring.Note = ""
	}
	if len(unsent) > 0 && ring.State == "running" {
		if late := ringExpired(ring, softwareParams(r)); expired || late {
			why := "Its maintenance window did not open before the ring's deadline, so nothing was sent"
			if late {
				why = expiredBeforeTurn
			}
			for _, a := range unsent {
				if err := s.expireUnsent(ctx, r, ring.RunID, a.AgentID, why); err != nil {
					return ring.Outcome, false, err
				}
			}
		} else {
			waiting = len(unsent)
			ring.Note = fmt.Sprintf("%d endpoint(s) not sent to yet; one outside its maintenance window waits for it to open", waiting)
			idle = false // the sender releases the guard
			go s.runCommandRing(r.ID, i)
		}
	}
	out, complete := softwareRingOutcome(ring.AgentIDs, actions, waiting, expired)
	return out, complete, nil
}

// expireUnsent records an endpoint whose window never opened in time, which
// also keeps it from being sent to later.
func (s *Server) expireUnsent(ctx context.Context, r *store.RingRollout, runID, agentID, why string) error {
	p := softwareParams(r)
	id := commandActionID(runID, agentID)
	if _, err := s.store.StartAgentActionOnce(ctx, store.AgentAction{ID: id, RunID: runID, AgentID: agentID,
		Kind: "software_" + p.Operation, Summary: r.SourceName, RequestedBy: p.RequestedBy}); err != nil {
		return err
	}
	return s.store.FinishAgentAction(ctx, agentID, id, "expired", why)
}

func ringExpired(ring *store.RolloutRing, p softwareRolloutParams) bool {
	return ring.StartedAt != nil && commandExpired(*ring.StartedAt, p.ExpireSeconds)
}

// sendCommandRing sends a ring in the background, unless that is already
// happening.
func (s *Server) sendCommandRing(r *store.RingRollout, i int) {
	if s.runs.claim(commandRingGuard(r.ID)) {
		go s.runCommandRing(r.ID, i)
	}
}

// runCommandRing sends ring i's command to each member not yet sent to, and
// waits for the replies. The caller has claimed the ring's guard.
func (s *Server) runCommandRing(rolloutID string, i int) {
	defer s.runs.release(commandRingGuard(rolloutID))
	ctx := context.Background()
	// Read again before each endpoint: a halt or an abort reaches the ones
	// still queued behind the ten at work.
	current := func() *store.RingRollout {
		r, err := s.store.GetRingRollout(ctx, rolloutID)
		if err != nil || r == nil || r.Status != "running" || r.CurrentRing != i || r.Rings[i].State != "running" {
			return nil
		}
		return r
	}
	r := current()
	if r == nil {
		return
	}
	fail := func(err error) {
		s.logger.Warn("send a rollout ring failed; retrying next tick", "rollout", rolloutID, "ring", i+1, "error", err)
	}
	pl, err := s.softwarePayload(ctx, rolloutID)
	if err != nil {
		fail(err)
		return
	}
	if _, halt, err := s.checkSoftwareRollout(ctx, r, pl); err != nil {
		fail(err)
		return
	} else if halt != "" {
		return // stop halts the rollout with the reason on its next step
	}
	p := softwareParams(r)
	values, _ := s.softwareRolloutValues(p, pl)
	pkg, err := withParameters(*pl.Package, values)
	if err != nil {
		fail(err)
		return
	}
	runID := r.Rings[i].RunID
	actions, err := s.store.SoftwareActionsForRun(ctx, runID)
	if err != nil {
		fail(err)
		return
	}
	unsent, err := s.unsentMembers(ctx, r.Rings[i].AgentIDs, actions)
	if err != nil {
		fail(err)
		return
	}
	var ready []store.AgentRecord
	for _, a := range unsent {
		if p.OverrideWindows || s.windowCheck(ctx, a.AgentID, "deploy", time.Now()).Allowed {
			ready = append(ready, a)
		}
	}
	if len(ready) == 0 {
		return
	}
	sem := make(chan struct{}, softwareSendsAtOnce)
	var wg sync.WaitGroup
	for _, a := range ready {
		sem <- struct{}{}
		// The next step records the endpoints an expired ring did not get to.
		if now := current(); now == nil || ringExpired(&now.Rings[i], p) {
			<-sem
			break
		}
		// The wait for a free slot can outlast a window.
		if !p.OverrideWindows && !s.windowCheck(ctx, a.AgentID, "deploy", time.Now()).Allowed {
			<-sem
			continue
		}
		action := store.AgentAction{ID: commandActionID(runID, a.AgentID), RunID: runID, AgentID: a.AgentID,
			Kind: "software_" + p.Operation, Summary: deploymentLabel(pkg, p.Operation), RequestedBy: p.RequestedBy}
		// No record, no command: without it a restart could not tell that
		// this endpoint has had its turn.
		if first, err := s.store.StartAgentActionOnce(ctx, action); err != nil || !first {
			if err != nil {
				fail(err)
			}
			<-sem
			continue
		}
		wg.Add(1)
		go func(a store.AgentRecord, action store.AgentAction) {
			defer wg.Done()
			defer func() { <-sem }()
			s.runSoftwareCommand(ctx, pkg, p.Operation, a.AgentID, a.Hostname, legacyCommand(pkg, pkg.Commands[a.OS], p.Operation), action)
		}(a, action)
	}
	wg.Wait()
}

// runSoftwareCommand sends one endpoint its command, waits for the result
// and records it on the action the caller has already started.
func (s *Server) runSoftwareCommand(ctx context.Context, pkg store.SoftwarePackage, operation, agentID, hostname, command string, action store.AgentAction) {
	out := ""
	files, err := s.packageFileRefs(ctx, pkg.ID)
	if err == nil {
		out, err = s.sendSoftwareCommand(ctx, agentID, command, pkg.CommandTimeoutSeconds, files)
	}
	status := softwareActionOutcome(err)
	detail := safeTruncate(softwareOutcomeDetail(status, err, out), 8000)
	if err := s.store.FinishAgentAction(ctx, agentID, action.ID, status, detail); err != nil {
		s.logger.Warn("finish software action failed", "error", err)
	}
	if status == "succeeded" {
		s.afterRemediation(ctx, agentID)
	}
	// One event per endpoint. A deployment that half-worked is the case
	// worth being able to reconstruct, and a single event for the whole run
	// cannot express it.
	outcome, sev := "ok", "info"
	if status != "succeeded" {
		outcome, sev = "failed", "warning"
	}
	s.audit(ctx, auditEvent{
		Action: "software." + operation + ".endpoint", Actor: action.RequestedBy,
		Target: pkg.Name, AgentID: agentID, Outcome: outcome, Severity: sev,
		Detail: map[string]any{"run_id": action.RunID, "hostname": hostname, "status": status},
	})
}

// withParameters is pkg with its commands' $(name) references filled in.
func withParameters(pkg store.SoftwarePackage, supplied map[string]string) (store.SoftwarePackage, error) {
	if len(pkg.Parameters) == 0 {
		return pkg, nil
	}
	values, err := resolveParameters(pkg.Parameters, supplied)
	if err != nil {
		return pkg, err
	}
	commands := make(map[string]store.SoftwareOps, len(pkg.Commands))
	for os, ops := range pkg.Commands {
		commands[os] = store.SoftwareOps{
			Install: substituteParameters(ops.Install, values),
			Update:  substituteParameters(ops.Update, values),
			Remove:  substituteParameters(ops.Remove, values),
		}
	}
	pkg.Commands = commands
	return pkg, nil
}
