package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/maintenance"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Playbooks: doing several things in order, per endpoint, and deciding at
// each step whether the next one still makes sense.
//
// "Patch it, wait for the reboot, verify, tell the person" was four things
// mustra could already do and one it could not: sequence them. Everything
// here is orchestration over commands that already exist — no new agent
// command, nothing new on the endpoint. A playbook is the server being
// patient on your behalf.
//
// Two decisions shape the whole engine:
//
// Each endpoint walks the steps on its own. A run is not a fleet-wide
// state machine that halts because one machine failed; machine seven can be
// stuck waiting to come back from a reboot while machine three is already
// finished. Anything else would mean the slowest endpoint sets the pace and
// one bad endpoint stops the other thirty-eight.
//
// A step's outcome is written when it happens, not at the end. The
// interesting moment for a rolling reboot is while it is still rolling.

const (
	// playbookConcurrency is how many endpoints walk their steps at once.
	// Deliberately low: a playbook step can be "reboot", and rebooting the
	// fleet in parallel is not orchestration, it is an outage.
	playbookConcurrency = 5

	defaultPackageStepTimeout = 20 * time.Minute
	defaultPatchStepTimeout   = 90 * time.Minute
	defaultCheckStepTimeout   = 2 * time.Minute
	defaultEnforceStepTimeout = 15 * time.Minute
	defaultNotifyStepTimeout  = 30 * time.Second
	// maxWaitForOnline caps "wait until it comes back". A machine that has
	// not checked in within this is not slow to reboot, it is not coming
	// back, and the step should say so rather than hold a run open forever.
	maxWaitForOnline = 30 * time.Minute
)

// Variables only so a test need not wait for them.
var (
	waitPoll = 15 * time.Second
	// waitSettle is how long an endpoint that keeps checking in is watched
	// for a restart. A restart is a delayed command (a minute, usually), and
	// the endpoint checks in as before until it goes down.
	waitSettle = 3 * time.Minute
)

// playbookStep is one thing to do. The kind decides which of the
// kind-specific fields matter; the control-flow fields apply to all of
// them.
type playbookStep struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// package | patch | notify | check | wait | enforce | approval | quarantine
	Kind string `json:"kind" api:"required"`

	// kind: package
	PackageID    string            `json:"package_id,omitempty"`
	RevisionID   string            `json:"revision_id,omitempty"`
	FollowLatest bool              `json:"follow_latest,omitempty"`
	Operation    string            `json:"operation,omitempty"` // install | update | remove
	Params       map[string]string `json:"params,omitempty"`

	// kind: notify
	MessageID string `json:"message_id,omitempty"`

	// kind: quarantine — Operation is "quarantine" (the default) or
	// "release"; QuarantineReason is recorded in the audit log for each
	// endpoint, after the playbook's name.
	QuarantineReason string `json:"quarantine_reason,omitempty"`

	// kind: enforce
	PolicyID string `json:"policy_id,omitempty"`

	// kind: check — the same rule dialect Comply and Enforce use
	Rules     []string `json:"rules,omitempty"`
	Condition string   `json:"condition,omitempty"`

	// kind: wait
	WaitSeconds   int  `json:"wait_seconds,omitempty"`
	WaitForOnline bool `json:"wait_for_online,omitempty"`

	// kind: approval — the run stops here until somebody with
	// playbooks.approve decides. ApprovalHours bounds how long it waits.
	ApprovalReason string `json:"approval_reason,omitempty"`
	ApprovalHours  int    `json:"approval_hours,omitempty"`

	// control flow
	RunIf          string `json:"run_if,omitempty"`     // always | previous_succeeded | previous_failed
	OnFailure      string `json:"on_failure,omitempty"` // stop | continue
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

func (st playbookStep) label(index int) string {
	if strings.TrimSpace(st.Name) != "" {
		return st.Name
	}
	return fmt.Sprintf("step %d (%s)", index+1, st.Kind)
}

func (st playbookStep) timeout(fallback time.Duration) time.Duration {
	if st.TimeoutSeconds > 0 {
		return time.Duration(st.TimeoutSeconds) * time.Second
	}
	return fallback
}

// commandStepTimeout is how long a step waits for a package's command. Without
// a timeout of its own it outlasts the wait in sendSoftwareCommand, so that a
// step does not fail while the endpoint is still allowed to run the command.
func commandStepTimeout(step playbookStep, commandSeconds int) time.Duration {
	return step.timeout(max(defaultPackageStepTimeout, time.Duration(commandSeconds)*time.Second+2*time.Minute))
}

// --- targeting and launching -----------------------------------------

func (s *Server) playbookTargets(ctx context.Context, pb store.Playbook) ([]store.AgentRecord, error) {
	// See enforceTargets: a playbook whose group was deleted targets nothing
	// until somebody chooses again, rather than every endpoint.
	if pb.GroupDeleted {
		return nil, nil
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	var members map[string]bool
	if pb.GroupID != "" {
		members, err = s.groupMemberIDSet(ctx, pb.GroupID)
		if err != nil {
			return nil, fmt.Errorf("this playbook's computer group could not be resolved: %w", err)
		}
	}
	var out []store.AgentRecord
	for _, a := range agents {
		if !a.Online {
			continue
		}
		if pb.OS != "" && a.OS != pb.OS {
			continue
		}
		if members != nil && !members[a.AgentID] {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func playbookTargetDesc(pb store.Playbook) string {
	where := "every endpoint"
	switch {
	case pb.GroupDeleted:
		where = "nothing — its computer group was deleted"
	case pb.GroupName != "":
		where = "group: " + pb.GroupName
	case pb.GroupID != "":
		where = "a computer group"
	}
	if pb.OS != "" {
		where += " · " + pb.OS
	}
	return where
}

// namedPlaybookTargets resolves a run on named endpoints. It narrows the
// playbook's own targeting and never widens it: a named endpoint the
// playbook does not reach (another group, another operating system, or any
// endpoint once its group was deleted) is skipped with the reason, as is
// one that is retired or offline. An endpoint not in inventory at all is an
// error, not a silent omission.
func (s *Server) namedPlaybookTargets(ctx context.Context, pb store.Playbook, ids []string) ([]store.AgentRecord, []string, error) {
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]store.AgentRecord, len(agents))
	for _, a := range agents {
		byID[a.AgentID] = a
	}
	targets, err := s.playbookTargets(ctx, pb)
	if err != nil {
		return nil, nil, err
	}
	targeted := make(map[string]bool, len(targets))
	for _, a := range targets {
		targeted[a.AgentID] = true
	}
	var out []store.AgentRecord
	var skipped []string
	seen := map[string]bool{}
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		a, ok := byID[id]
		switch {
		case !ok:
			return nil, nil, fmt.Errorf("no endpoint %q", id)
		case !a.Managed:
			skipped = append(skipped, a.Hostname+": retired")
		case !a.Online:
			skipped = append(skipped, a.Hostname+": offline")
		case pb.OS != "" && a.OS != pb.OS:
			skipped = append(skipped, a.Hostname+": not "+pb.OS)
		case pb.GroupDeleted:
			skipped = append(skipped, a.Hostname+": this playbook's computer group was deleted")
		case !targeted[id]:
			skipped = append(skipped, a.Hostname+": not targeted by this playbook")
		default:
			out = append(out, a)
		}
	}
	return out, skipped, nil
}

// launchPlaybookOn resolves targets, records the run, and walks it in the
// background. It returns as soon as the run exists, because a playbook that
// waits for a reboot is not something to hold an HTTP request open for.
//
// only restricts the run to those endpoints, among those the playbook
// targets; nil means all of them. It narrows and never widens, so a
// restriction naming nothing the playbook reaches starts nothing. It does
// no access checks of its own: Run now is checked against the caller, and
// a schedule or trigger goes through launchUnattendedPlaybook.
func (s *Server) launchPlaybookOn(ctx context.Context, pb store.Playbook, who string, only map[string]bool) (string, int, error) {
	return s.launchPlaybookClaiming(ctx, pb, who, only, playbookClaim(pb.ID))
}

// errPlaybookNoTargets and playbookRunningError are why a playbook did not
// start without anything being wrong.
var errPlaybookNoTargets = errors.New("no online endpoint matches this playbook's targeting")

type playbookRunningError string

func (e playbookRunningError) Error() string { return fmt.Sprintf("%q is already running", string(e)) }

// playbookNotStarted tells people that a playbook nobody was watching could
// not start: what, as "Scheduled", and why. One with nothing online to run
// on, or still going from last time, is as it should be and only logged.
func (s *Server) playbookNotStarted(ctx context.Context, what string, pb store.Playbook, err error) {
	var running playbookRunningError
	if errors.Is(err, errPlaybookNoTargets) || errors.As(err, &running) {
		s.logger.Info("playbook not started", "how", what, "playbook", pb.Name, "reason", err)
		return
	}
	s.logger.Warn("playbook did not start", "how", what, "playbook", pb.Name, "error", err)
	s.notify(ctx, "warning", playbooksSource, what+" playbook could not start: "+pb.Name, err.Error(), "/playbooks")
}

// launchPlaybookClaiming is launchPlaybookOn under a chosen claim: no
// second run starts under the same one until this run ends.
func (s *Server) launchPlaybookClaiming(ctx context.Context, pb store.Playbook, who string, only map[string]bool, claim string) (string, int, error) {
	var steps []playbookStep
	if err := json.Unmarshal(pb.Steps, &steps); err != nil || len(steps) == 0 {
		return "", 0, fmt.Errorf("this playbook has no usable steps")
	}
	if err := s.freezePlaybookRevisions(ctx, steps, pb.OS); err != nil {
		return "", 0, err
	}
	pb.Steps, _ = json.Marshal(steps)
	targets, err := s.playbookTargets(ctx, pb)
	if err != nil {
		return "", 0, err
	}
	targetDesc := playbookTargetDesc(pb)
	if only != nil {
		kept := targets[:0:0]
		for _, a := range targets {
			if only[a.AgentID] {
				kept = append(kept, a)
			}
		}
		targets = kept
		targetDesc += fmt.Sprintf(" · %d selected endpoint(s)", len(targets))
	}
	if len(targets) == 0 {
		return "", 0, errPlaybookNoTargets
	}

	// Same reasoning as Enforce, with sharper consequences: a playbook step
	// can be "reboot" or "install this package", and two passes at once
	// means the same endpoint gets it twice, concurrently. The claim is held
	// until the walk finishes, which is why it is released by executePlaybook
	// rather than here — this function returns as soon as the run exists.
	runID := idgen.New("pbr-")
	if !s.runs.claimFor(claim, runID) {
		return "", 0, playbookRunningError(pb.Name)
	}

	s.walks.begin(runID)
	requester, _, _ := accessPrincipal(ctx) // nobody, for a schedule or a trigger
	if err := s.store.StartPlaybookRun(ctx, store.PlaybookRun{
		ID: runID, PlaybookID: pb.ID, Name: pb.Name, Steps: pb.Steps,
		TargetDesc: targetDesc, AgentCount: len(targets), TriggeredBy: who, RequesterID: requester,
	}); err != nil {
		s.walks.end(runID, func() func() { return func() {} })
		s.runs.release(claim)
		return "", 0, err
	}
	// Also a deployment, sharing the run ID. Every per-endpoint action a
	// step takes is recorded against it, so a playbook shows up beside
	// patches and software rather than being the one thing that touches
	// machines without appearing where people look for what touched them.
	if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{
		ID: runID, ScheduleName: "Playbook: " + pb.Name,
		TargetDesc: targetDesc, AgentCount: len(targets), TriggeredBy: who,
	}); err != nil {
		s.logger.Warn("playbook: could not record the deployment row", "playbook", pb.Name, "error", err)
	}

	s.audit(ctx, auditEvent{
		Action: "playbook.run", Actor: who, Target: pb.Name, Severity: "notice",
		Detail: map[string]any{"run_id": runID, "steps": len(steps), "endpoints": len(targets)},
	})
	s.logger.Info("playbook run starting", "playbook", pb.Name, "run_id", runID,
		"steps", len(steps), "endpoints", len(targets), "by", who)

	go s.executePlaybook(context.WithoutCancel(ctx), runID, claim, pb.Name, steps, targets, who)
	return runID, len(targets), nil
}

func (s *Server) executePlaybook(ctx context.Context, runID, claim, name string,
	steps []playbookStep, targets []store.AgentRecord, who string) {

	// Claimed in launchPlaybookOn, released here: the run is not finished
	// until every endpoint has walked its steps, which is minutes or hours
	// after the HTTP request returned.
	defer s.runs.release(claim)

	s.walkEndpoints(ctx, runID, name, steps, targets, who, 0)
}

// playbookRunStatus describes a whole run from its endpoints' outcomes.
// "partial" exists because it is the common case and the one worth acting
// on: thirty-six endpoints patched and three did not is neither a success
// nor a failure, and calling it either sends somebody to the wrong place.
func playbookRunStatus(succeeded, failed int) string {
	switch {
	case succeeded == 0:
		return "failed"
	case failed > 0:
		return "partial"
	default:
		return "succeeded"
	}
}

// walkPlaybook runs one endpoint's whole sequence, to the end, to the step
// that stops it, or to an approval it has to wait for. How it went is in the
// recorded steps (playbookTally).
func (s *Server) walkPlaybook(ctx context.Context, runID string, steps []playbookStep,
	target store.AgentRecord, who string, from int) {

	// The outcome of the last step that actually ran. A skipped step does
	// not become the new "previous": three conditional steps in a row
	// should all be judged against the last real result, not against each
	// other's absence.
	//
	// A resumed walk starts at "succeeded" because the step it resumes
	// after is an approval that was granted, and a granted approval is a
	// success.
	prev := "succeeded"

	// When the endpoint had booted before the last step that did something to
	// it, for a wait step to tell a restart by.
	var bootBefore *time.Time

	for i, step := range steps {
		if i < from {
			continue
		}
		row := store.PlaybookStepResult{
			RunID: runID, AgentID: target.AgentID, Hostname: target.Hostname,
			StepIndex: i, StepName: step.label(i), Kind: step.Kind,
		}
		if reason, run := shouldRunStep(step.RunIf, prev); !run {
			_ = s.store.RecordSkippedPlaybookStep(ctx, row, reason)
			continue
		}
		if step.Kind == "approval" {
			// One gate for the run, not one per endpoint: asking forty
			// people to approve the same change forty times is not an
			// approval gate. Every endpoint that reaches it joins the same
			// pending decision and stops here.
			// One that arrives once the decision is made follows it.
			waiting, status, detail := s.parkForApproval(ctx, runID, step, i, target, who, row)
			if waiting {
				return
			}
			_ = s.store.FinishPlaybookStep(ctx, runID, target.AgentID, i, status, detail)
			if status != "succeeded" {
				s.skipPlaybookSteps(ctx, runID, steps, target.AgentID, target.Hostname, i+1, detail)
				return
			}
			prev = status
			continue
		}
		if err := s.store.StartPlaybookStep(ctx, row); err != nil {
			s.logger.Warn("playbook: could not record a step start", "run_id", runID, "error", err)
		}

		if step.Kind != "wait" || bootBefore == nil {
			if _, boot, err := s.store.AgentLastSeen(ctx, target.AgentID); err == nil {
				bootBefore = boot
			}
		}
		var status, detail string
		if step.Kind == "wait" {
			status, detail = s.stepWait(ctx, step, target, bootBefore)
		} else {
			status, detail = s.runPlaybookStep(ctx, runID, step, target, who)
		}
		if err := s.store.FinishPlaybookStep(ctx, runID, target.AgentID, i, status, detail); err != nil {
			s.logger.Warn("playbook: could not record a step result", "run_id", runID, "error", err)
		}
		// Only a real outcome becomes the new "previous". A package with no
		// command for this platform reports "skipped" precisely so it does
		// not halt a mixed-platform playbook — but recording that as the
		// previous outcome made every later `previous_succeeded` step skip
		// too, cascading to the end of the run.
		if status != "skipped" {
			if status == "succeeded" {
				prev = status
			} else {
				prev = "failed"
			}
		}

		if status != "succeeded" && status != "skipped" {
			// Only a failure the author did *not* anticipate counts against
			// the endpoint. "Carry on anyway" is a declaration that this
			// step failing is survivable, and a run status that ignores it
			// makes the setting meaningless — worse, a gate-style check is
			// *supposed* to fail on most machines ("is a reboot pending?"),
			// so counting it would paint every run red forever. The step
			// itself is still recorded as failed, and shows red in the grid.
			if step.OnFailure != "continue" {
				s.skipPlaybookSteps(ctx, runID, steps, target.AgentID, target.Hostname, i+1,
					"an earlier step failed and this playbook stops there")
				return
			}
		}
	}
}

// shouldRunStep applies a step's condition to what the previous step did.
func shouldRunStep(runIf, prev string) (skipReason string, run bool) {
	switch runIf {
	case "previous_succeeded":
		if prev != "succeeded" {
			return "skipped: the previous step did not succeed", false
		}
	case "previous_failed":
		if prev != "failed" {
			return "skipped: this step only runs when the previous one fails", false
		}
	}
	return "", true
}

// --- the steps themselves --------------------------------------------

// playbookStepModule is the module whose action group bounds a step, for the
// steps that change an endpoint.
var playbookStepModule = map[string]string{"package": "deploy", "patch": "patches", "enforce": "enforce", "quarantine": "shell"}

func (s *Server) runPlaybookStep(ctx context.Context, runID string, step playbookStep,
	target store.AgentRecord, who string) (status, detail string) {

	// A step is an operation of its module, and what that module may not act
	// on it may not reach by way of a playbook either.
	if module := playbookStepModule[step.Kind]; module != "" {
		why, err := s.outsideActionGroup(ctx, module, target.AgentID)
		if err != nil {
			return "failed", err.Error()
		}
		if why != "" {
			return "skipped", why
		}
	}
	switch step.Kind {
	case "package":
		return s.stepPackage(ctx, runID, step, target, who)
	case "patch":
		return s.stepPatch(ctx, runID, step, target, who)
	case "notify":
		return s.stepNotify(ctx, runID, step, target, who)
	case "check":
		return s.stepCheck(ctx, step, target)
	case "enforce":
		return s.stepEnforce(ctx, step, target, who)
	case "quarantine":
		return s.stepQuarantine(ctx, runID, step, target, who)
	case "approval", "wait":
		// Handled in walkPlaybook: an approval stops the whole run rather
		// than this one endpoint, and a wait needs to know what came before.
		return "failed", "internal: this step reached the step runner"
	default:
		return "failed", "unknown step kind: " + step.Kind
	}
}

func (s *Server) stepPackage(ctx context.Context, runID string, step playbookStep,
	target store.AgentRecord, who string) (string, string) {

	pkg, err := s.store.GetSoftwarePackage(ctx, step.PackageID)
	if err != nil || pkg == nil {
		return "failed", "that package no longer exists"
	}
	operation := step.Operation
	if operation == "" {
		operation = "install"
	}
	if pkg.DeployRevision != "" {
		if step.RevisionID != "" {
			pkg.DeployRevision = step.RevisionID
		}
		return s.publishedPlaybookPackage(ctx, runID, *pkg, operation, step, target, who)
	}
	if !pkg.Enabled {
		return "failed", disabledPackage(*pkg)
	}
	command := legacyCommand(*pkg, pkg.Commands[target.OS], operation)
	if strings.TrimSpace(command) == "" {
		// Not a failure. A package with nothing to run on this platform is
		// a package that does not apply here, and failing the endpoint for
		// that would halt a mixed-platform playbook on its first step.
		return "skipped", fmt.Sprintf("%s has no %s command for %s", pkg.Name, operation, target.OS)
	}
	scope, err := s.agentsInGroups(ctx, pkg.GroupIDs)
	if err != nil {
		return "failed", "the package's computer groups could not be read: " + err.Error()
	}
	if scope != nil && !scope[target.AgentID] {
		return "skipped", "outside " + pkg.Name + "'s computer groups"
	}
	// The same gates a deployment has. Like there, a package can be removed
	// from a full disk.
	if ok, why := meetsRequirements(*pkg, target); !ok {
		return "skipped", pkg.Name + " " + why
	}
	if operation != "remove" && pkg.Requirements.MinDiskGB > 0 {
		rec, err := s.store.GetSensorData(ctx, target.AgentID, string(proto.SensorDisks))
		if err != nil {
			return "failed", "free disk space: " + err.Error()
		}
		if rec != nil {
			if ok, why := enoughDisk(*pkg, agentApps{freeDiskGB: systemDiskFree(target.OS, rec.Data)}); !ok {
				return "skipped", pkg.Name + " " + why
			}
		}
	}
	values, err := resolveParameters(pkg.Parameters, step.Params)
	if err != nil {
		return "failed", "parameters: " + err.Error()
	}
	command = substituteParameters(command, values)
	if why := s.awaitDeployWindow(ctx, target.AgentID, step); why != "" {
		return "failed", why
	}

	actionID := idgen.New("act-")
	if err := s.store.StartAgentAction(ctx, store.AgentAction{
		ID: actionID, RunID: runID, AgentID: target.AgentID, Kind: "software_" + operation,
		Summary: deploymentLabel(*pkg, operation), RequestedBy: who,
	}); err != nil {
		s.logger.Warn("playbook: could not record a package action", "error", err)
	}
	sctx, cancel := context.WithTimeout(ctx, commandStepTimeout(step, pkg.CommandTimeoutSeconds))
	defer cancel()
	out := ""
	files, err := s.packageFileRefs(ctx, pkg.ID)
	if err == nil {
		out, err = s.sendSoftwareCommand(sctx, target.AgentID, command, pkg.CommandTimeoutSeconds, files)
	}
	if err != nil {
		// The endpoint's action keeps timeout and no-response apart from a
		// failure; the step still halts the playbook as failed either way.
		status := softwareActionOutcome(err)
		detail := safeTruncate(softwareOutcomeDetail(status, err, out), 8000)
		_ = s.store.FinishAgentAction(ctx, target.AgentID, actionID, status, detail)
		return "failed", detail
	}
	_ = s.store.FinishAgentAction(ctx, target.AgentID, actionID, "succeeded", out)
	return "succeeded", out
}

// patchStepPoll is how often a patch step looks whether its job has ended,
// and a package step whether the maintenance window has opened.
var patchStepPoll = 20 * time.Second

// awaitDeployWindow waits for the endpoint's maintenance window, as the job of
// a published package does, and returns why the step ends when the window does
// not open within the step's timeout. The step fails then, for the steps after
// it may count on the command.
func (s *Server) awaitDeployWindow(ctx context.Context, agentID string, step playbookStep) string {
	limit := step.timeout(defaultPackageStepTimeout)
	deadline := time.Now().Add(limit)
	for {
		window := s.windowCheck(ctx, agentID, "deploy", time.Now())
		if window.Allowed {
			return ""
		}
		if !time.Now().Before(deadline) {
			return "not run: the maintenance window did not open within " + limit.String() + ": " + window.Reason
		}
		select {
		case <-ctx.Done():
			return "the server stopped waiting"
		case <-time.After(min(patchStepPoll, time.Until(deadline))):
		}
	}
}

// stepPatch applies pending patches and then waits for the real outcome.
//
// This is the step that justifies the engine. apply_patches acknowledges
// immediately and reports what actually happened minutes or hours later, so
// "patch then verify" done by hand means a person watching a page. Here the
// server does the waiting: it polls the action row until the agent's result
// lands, and only then decides whether the next step still applies.
//
// The job itself is one like any other: the patch lists covering the
// endpoint choose what it installs, it waits for the maintenance window, and
// it is refused while another one is open.
func (s *Server) stepPatch(ctx context.Context, runID string, step playbookStep,
	target store.AgentRecord, who string) (string, string) {

	if why := patchUnsupportedReason(target); why != "" {
		return "skipped", why
	}
	action := store.AgentAction{
		ID: idgen.New("act-"), RunID: runID, AgentID: target.AgentID, Kind: "patch_apply",
		Summary: "Apply pending patches", RequestedBy: who,
	}
	window := s.windowCheck(ctx, target.AgentID, "patch", time.Now())
	status := "started"
	if !window.Allowed {
		status = "waiting" // patchWaitLoop sends it once the window opens
	}
	busy, err := s.store.ClaimPatchAction(ctx, action, status, window.Reason)
	if err != nil {
		return "failed", "could not record the patch job: " + err.Error()
	}
	if busy != nil {
		s.recordPatchRefusal(ctx, action, patchBusyReason(*busy))
		return "failed", patchBusyReason(*busy)
	}
	if window.Allowed {
		if ok, why := s.dispatchPatchApply(ctx, target, runID, action.ID, patchRestart{}, nil); !ok {
			if now, err := s.store.GetAgentAction(ctx, action.ID); err == nil && now.Status == "skipped" {
				return "skipped", why
			}
			return "failed", "the endpoint was not patched: " + why
		}
	}

	deadline := time.Now().Add(step.timeout(defaultPatchStepTimeout))
	for {
		select {
		case <-ctx.Done():
			return "failed", "the server stopped waiting"
		case <-time.After(patchStepPoll):
		}
		now, err := s.store.GetAgentAction(ctx, action.ID)
		if err == nil && now.FinishedAt != nil {
			if now.Status == "succeeded" || now.Status == "skipped" {
				return now.Status, now.Detail
			}
			return "failed", now.Detail
		}
		if time.Now().After(deadline) {
			// The action is left open on purpose: the endpoint may still be
			// installing, and the agent will close it when it finishes. What
			// timed out is this step's patience, not the patch job.
			limit := step.timeout(defaultPatchStepTimeout).String()
			if err == nil && now.Status == "waiting" {
				return "failed", "the patch job was still waiting for the maintenance window after " + limit + ", and goes on by itself when it opens: " + now.Detail
			}
			return "failed", "the patch job had not reported back after " + limit + "; it may still be installing"
		}
	}
}

func (s *Server) stepNotify(ctx context.Context, runID string, step playbookStep,
	target store.AgentRecord, who string) (string, string) {

	msg, err := s.store.GetEUNMessage(ctx, step.MessageID)
	if err != nil || msg == nil {
		return "failed", "that message no longer exists"
	}
	// The endpoint would not show it, and the step would claim it had.
	if msg.DeadlineAt != nil && !msg.DeadlineAt.After(time.Now()) {
		return "failed", "that message's deadline has passed; set a later one"
	}
	actionID := idgen.New("act-")
	if err := s.store.StartAgentAction(ctx, store.AgentAction{
		ID: actionID, RunID: runID, AgentID: target.AgentID, Kind: "end_user_notification",
		Summary: msg.Title, RequestedBy: who,
	}); err != nil {
		s.logger.Warn("playbook: could not record a notification action", "error", err)
	}
	n := eunToProto(*msg)
	payload, err := json.Marshal(proto.AgentCommand{
		Cmd: "notify_user", Notify: &n, RunID: runID, ActionID: actionID, SentAt: time.Now().UTC(),
	})
	if err != nil {
		return "failed", err.Error()
	}
	data, err := s.commandAgent(ctx, target.AgentID, payload, step.timeout(defaultNotifyStepTimeout))
	if err != nil {
		status := unansweredStatus(err)
		_ = s.store.FinishAgentAction(ctx, target.AgentID, actionID, status, "did not respond: "+noReplyReason(err))
		return status, "the endpoint did not confirm the message: " + noReplyReason(err)
	}
	var res proto.AgentCommandResult
	if err := json.Unmarshal(data, &res); err != nil || !res.OK {
		reason := res.Error
		if reason == "" {
			reason = "malformed response"
		}
		_ = s.store.FinishAgentAction(ctx, target.AgentID, actionID, "failed", reason)
		return "failed", reason
	}
	// Delivered, which is not the same as answered — the action stays open
	// for the person's reply, exactly as a hand-sent notification does.
	return "succeeded", "the endpoint has the message"
}

// stepCheck is the gate. It evaluates rules on the endpoint and passes or
// fails, which is what makes "verify" a step rather than a hope.
func (s *Server) stepCheck(ctx context.Context, step playbookStep, target store.AgentRecord) (string, string) {
	if len(step.Rules) == 0 {
		return "failed", "this check defines no rules"
	}
	check := proto.ComplianceCheck{
		ID: "playbook-check", Title: step.Name,
		Condition: step.Condition, Rules: step.Rules,
	}
	payload, err := json.Marshal(proto.AgentCommand{
		Cmd: "run_compliance", Checks: []proto.ComplianceCheck{check},
		WaitSeconds: int(step.timeout(defaultCheckStepTimeout) / time.Second),
	})
	if err != nil {
		return "failed", err.Error()
	}
	data, err := s.commandAgent(ctx, target.AgentID, payload, step.timeout(defaultCheckStepTimeout))
	if err != nil {
		return "failed", "the endpoint did not answer the check: " + noReplyReason(err)
	}
	var res proto.AgentCommandResult
	if err := json.Unmarshal(data, &res); err != nil || !res.OK {
		reason := res.Error
		if reason == "" {
			reason = "malformed response"
		}
		return "failed", reason
	}
	if len(res.Results) == 0 {
		return "failed", "the endpoint returned no result for this check"
	}
	r := res.Results[0]
	switch r.State {
	case "pass":
		return "succeeded", "passed"
	case "unknown":
		// Not a pass. The same reason "unknown" exists in Comply: a gate
		// that opens because nobody could evaluate it is worse than one
		// that stays shut.
		return "failed", "could not be evaluated on this endpoint: " + r.Detail
	default:
		return "failed", r.Detail
	}
}

func (s *Server) stepEnforce(ctx context.Context, step playbookStep,
	target store.AgentRecord, who string) (string, string) {

	policy, err := s.store.GetEnforcePolicy(ctx, step.PolicyID)
	if err != nil {
		return "failed", "could not read the enforce policy: " + err.Error()
	}
	if policy == nil {
		return "failed", "that enforce policy no longer exists"
	}
	sctx, cancel := context.WithTimeout(ctx, step.timeout(defaultEnforceStepTimeout))
	defer cancel()
	summary, err := s.runEnforceOn(sctx, *policy, []store.AgentRecord{target}, who)
	if err != nil {
		return "failed", err.Error()
	}
	detail := fmt.Sprintf("compliant %d, remediated %d, drifted %d, failed %d, unknown %d",
		summary.Compliant, summary.Remediated, summary.Drifted, summary.Failed, summary.Unknown)
	return enforceStepStatus(summary), detail
}

// enforceStepStatus is how one endpoint's enforce step went. A setting nobody
// could judge is no failure by itself (it may be for another platform), but
// when that is all there is, nothing was enforced or even looked at.
func enforceStepStatus(sum enforceRunSummary) string {
	judged := sum.Compliant + sum.Remediated + sum.Drifted
	if sum.Failed > 0 || sum.Unreached > 0 || sum.Unknown > 0 && judged == 0 {
		return "failed"
	}
	return "succeeded"
}

// stepWait is how a playbook survives a reboot.
//
// Waiting for a fixed number of seconds is a guess. The real question is
// whether the endpoint has been down and is back. A heartbeat newer than this
// step does not answer it: a restart is asked for with a delay, and until it
// goes down the endpoint checks in as always. So the wait ends when the
// endpoint has booted since bootBefore, or was seen offline and is back
// (a container keeps its host's boot time). One that only keeps checking in
// is watched for waitSettle, and then taken to have had no restart to do.
func (s *Server) stepWait(ctx context.Context, step playbookStep, target store.AgentRecord, bootBefore *time.Time) (string, string) {
	started := time.Now()
	if step.WaitSeconds > 0 {
		select {
		case <-ctx.Done():
			return "failed", "the server stopped waiting"
		case <-time.After(time.Duration(step.WaitSeconds) * time.Second):
		}
	}
	// After the fixed wait, not before: a step configured with both would
	// otherwise accept a heartbeat sent during the sleep — from the machine
	// that has not gone down yet — and report it as having come back.
	since := time.Now().UTC()
	if !step.WaitForOnline {
		return "succeeded", fmt.Sprintf("waited %ds", step.WaitSeconds)
	}

	limit := step.timeout(maxWaitForOnline)
	deadline := since.Add(limit)
	settled := started.Add(min(waitSettle, limit))
	wentAway := false
	for {
		beat, boot, err := s.store.AgentLastSeen(ctx, target.AgentID)
		if err == nil && beat != nil {
			switch {
			case time.Since(*beat) >= s.staleAfter():
				wentAway = true
			case !beat.After(since):
			case rebootedSince(bootBefore, boot):
				return "succeeded", "restarted at " + boot.UTC().Format(time.RFC3339) + " and checked in again at " + beat.Format(time.RFC3339)
			case wentAway:
				return "succeeded", "was offline and checked in again at " + beat.Format(time.RFC3339)
			case !time.Now().Before(settled):
				return "succeeded", "checked in at " + beat.Format(time.RFC3339) + "; no restart was seen"
			}
		}
		if time.Now().After(deadline) {
			return "failed", "the endpoint had not checked in again after " + limit.String()
		}
		select {
		case <-ctx.Done():
			return "failed", "the server stopped waiting"
		case <-time.After(waitPoll):
		}
	}
}

// rebootedSince reports whether boot is a later boot than before. Both are the
// endpoint's own clock less its uptime, so the same boot moves by a second or
// so between reports.
func rebootedSince(before, boot *time.Time) bool {
	return before != nil && boot != nil && boot.Sub(*before) > time.Minute
}

// --- the schedule ----------------------------------------------------

func (s *Server) playbookSchedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runDuePlaybooks(ctx)
		}
	}
}

func (s *Server) runDuePlaybooks(ctx context.Context) {
	due, err := s.store.DuePlaybooks(ctx, time.Now().UTC())
	if err != nil {
		s.logger.Warn("playbook: could not check for due runs", "error", err)
		return
	}
	for _, d := range due {
		// Read again: waking the targets of the ones before this can take a
		// while, and it may have been edited or disabled meanwhile.
		current, err := s.store.GetPlaybook(ctx, d.ID)
		if err != nil {
			s.logger.Warn("playbook: could not read a due playbook", "playbook", d.Name, "error", err)
			continue
		}
		if current == nil || !current.Enabled || current.NextRunAt == nil || current.NextRunAt.After(time.Now()) {
			continue
		}
		pb := *current
		allowed := unattendedPlaybookAllowed(pb)
		if allowed == nil && s.playbookWaking(ctx, pb) {
			continue
		}
		// The next run is computed and stored before launching. A playbook
		// whose steps take longer than its interval must not pile up on
		// itself, and a launch that fails must not leave it due forever.
		next, err := maintenance.NextRun(pb.ScheduleKind, pb.TimeOfDay, pb.Weekday, pb.Timezone, time.Now().UTC())
		if err != nil {
			s.logger.Warn("playbook: bad schedule", "playbook", pb.Name, "error", err)
			next = nil
		}
		booked, err := s.store.MarkPlaybookRun(ctx, pb.ID, pb.NextRunAt, time.Now().UTC(), next)
		if err != nil {
			// Started unbooked, it would start again every minute.
			s.logger.Warn("playbook: could not update the schedule; not starting", "playbook", pb.Name, "error", err)
			continue
		}
		if !booked {
			continue // edited since it was read; the edit decides when it runs
		}
		if allowed != nil {
			s.playbookNotStarted(ctx, "Scheduled", pb, allowed)
			continue
		}
		// As whoever last saved it, the schedule included (playbook_authz.go).
		if _, _, err := s.launchUnattendedPlaybook(ctx, pb, "scheduler", playbookAuthor(pb)); err != nil {
			// Still running from the previous firing: skipping is the point
			// of the guard. A playbook that waits for a reboot can easily
			// outlast a daily interval on a slow endpoint.
			s.playbookNotStarted(ctx, "Scheduled", pb, err)
		}
	}
}

// playbookWaking is the wake-first step (wake_first.go) of a scheduled
// playbook run.
func (s *Server) playbookWaking(ctx context.Context, pb store.Playbook) bool {
	return s.wakeBeforeFiring(ctx, wakeFirst{
		What: "playbook", Name: pb.Name, Source: "playbook", Author: playbookAuthor(pb), Module: "playbooks",
		Minutes: pb.WakeMinutes, DueAt: pb.NextRunAt, StartedAt: pb.WakeStartedAt,
		Targets: func(context.Context) ([]string, error) {
			// Still walking its last run: this one will be skipped.
			if !s.runs.claim("playbook:" + pb.ID) {
				return nil, nil
			}
			s.runs.release("playbook:" + pb.ID)
			return s.playbookReachIDs(ctx, pb.GroupID, pb.OS, pb.GroupDeleted)
		},
		Started: func(at time.Time) (bool, error) {
			return s.store.SetPlaybookWakeStarted(ctx, pb.ID, pb.NextRunAt, at)
		},
	})
}
