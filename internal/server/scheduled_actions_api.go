package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/maintenance"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Scheduled actions: run a package on a cadence.
//
// Patch schedules already existed, which quietly said recurring work was a
// patching concern. It is not — restarting a service every Sunday, clearing
// a cache nightly, re-running a compliance script weekly are the same shape,
// and doing any of them meant somebody remembering to click Deploy.
//
// Firing one goes through exactly the same path as an interactive deploy:
// applicability is evaluated fresh, parameters are resolved and validated,
// files are staged, and the result is a deployment like any other. A
// schedule that took its own shortcut would be a second code path with
// second bugs, and the one running unattended at 3am is the worst place to
// discover them.

// listScheduledActionsResponse is what GET /api/schedules answers.
type listScheduledActionsResponse struct {
	Schedules []store.ScheduledAction `json:"schedules"`
}

func (s *Server) handleListScheduledActions(w http.ResponseWriter, r *http.Request) {
	acts, err := s.store.ListScheduledActions(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if acts == nil {
		acts = []store.ScheduledAction{}
	}
	writeJSONResponse(w, listScheduledActionsResponse{Schedules: acts})
}

// saveScheduledActionRequest is the body of POST /api/schedules and PUT
// /api/schedules/{id}.
type saveScheduledActionRequest struct {
	store.ScheduledAction
	// Enabled left out of an update stays as it is. A new schedule is then
	// on if it names endpoints or computer groups; one that does not, and
	// so may run on the whole fleet, is saved switched off.
	Enabled *bool `json:"enabled"`
}

func (s *Server) handleUpsertScheduledAction(w http.ResponseWriter, r *http.Request) {
	var req saveScheduledActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	body := req.ScheduledAction
	id := r.PathValue("id")
	if id == "" {
		id = body.ID
	}
	now, err := s.store.GetScheduledAction(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	keepScheduleTargets(&body, now)
	switch {
	case req.Enabled != nil:
		body.Enabled = *req.Enabled
	case now != nil:
		body.Enabled = now.Enabled
	default:
		body.Enabled = body.TargetAgent != "" || len(cleanIDs(body.AgentIDs))+len(cleanIDs(body.GroupIDs)) > 0
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		http.Error(w, "a name is required", http.StatusBadRequest)
		return
	}
	pkg, err := s.store.GetSoftwarePackage(r.Context(), body.PackageID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if pkg == nil {
		http.Error(w, "no such package", http.StatusNotFound)
		return
	}
	if pkg.DeployRevision != "" && !body.FollowLatest && body.RevisionID == "" {
		body.RevisionID = pkg.DeployRevision
	}
	if pkg.Kind == store.KindAction && pkg.DeployRevision != "" {
		body.Operation = "run"
	}
	// Only what is left out has a default: a mistyped one would do something
	// else than was asked, every night.
	switch body.Operation {
	case "":
		body.Operation = "install"
	case "install", "update", "remove", "run":
	default:
		http.Error(w, fmt.Sprintf(`unknown operation %q: use "install", "update", "remove" or "run"`, body.Operation), http.StatusBadRequest)
		return
	}
	if pkg.DeployRevision != "" {
		revisionID := body.RevisionID
		if body.FollowLatest {
			revisionID = pkg.DeployRevision
		}
		rev, e := s.store.GetDeployRevision(r.Context(), revisionID)
		if e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		if rev == nil || !rev.Published || rev.Retired || rev.PackageID != pkg.ID {
			http.Error(w, "select a published revision of this package", 400)
			return
		}
		if e = validateRevisionInputs(rev.Definition, body.Operation, body.TargetOS, body.Parameters); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}

	}
	switch body.Kind {
	case "":
		body.Kind = "daily"
	case "once", "daily", "weekly":
	default:
		http.Error(w, fmt.Sprintf(`unknown kind %q: use "once", "daily" or "weekly"`, body.Kind), http.StatusBadRequest)
		return
	}
	if body.TimeOfDay == "" {
		body.TimeOfDay = "03:00"
	}
	if body.ExpireSeconds < 0 || body.ExpireSeconds > 31536000 {
		http.Error(w, "expiry must be 0–31536000 seconds", http.StatusBadRequest)
		return
	}
	if !s.requireOverride(w, r, body.OverrideWindows) || !s.requireWakeFirst(w, r, body.WakeMinutes) {
		return
	}
	if body.PlanID != "" {
		plan, e := s.store.GetDeploymentPlan(r.Context(), body.PlanID)
		if e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
		if plan == nil || len(plan.Rings) == 0 {
			http.Error(w, "no such rollout plan", http.StatusBadRequest)
			return
		}
	}
	if body.NotifyMessageID != "" {
		if m, e := s.store.GetEUNMessage(r.Context(), body.NotifyMessageID); e != nil || m == nil {
			http.Error(w, "no such end-user notification", http.StatusBadRequest)
			return
		}
	}
	named := len(body.AgentIDs)+len(body.GroupIDs) > 0
	body.AgentIDs, body.GroupIDs = cleanIDs(body.AgentIDs), cleanIDs(body.GroupIDs)
	// Without any targets the schedule is for the whole fleet, which a list
	// of blanks did not ask for.
	if named && len(body.AgentIDs)+len(body.GroupIDs) == 0 {
		http.Error(w, "agent_ids and group_ids hold only blank IDs: name the targets, or leave both empty for every endpoint", http.StatusBadRequest)
		return
	}
	if len(body.AgentIDs) > 5000 || len(body.GroupIDs) > 200 {
		http.Error(w, "too many targets for one schedule", http.StatusBadRequest)
		return
	}

	// Validated now rather than at 3am. A parameterised package whose values
	// are wrong should fail while somebody is looking at the form, not
	// silently every night until someone notices.
	if len(pkg.Parameters) > 0 {
		if _, perr := resolveParameters(pkg.Parameters, body.Parameters); perr != nil {
			http.Error(w, perr.Error(), http.StatusBadRequest)
			return
		}
	}

	if body.Timezone, err = maintenance.Zone(body.Timezone); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	next, err := maintenance.NextRun(body.Kind, body.TimeOfDay, body.Weekday, body.Timezone, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if id := r.PathValue("id"); id != "" {
		body.ID = id
	}
	if body.Kind == "once" {
		if body.RunAt == nil {
			http.Error(w, "a one-off schedule needs a date and time", http.StatusBadRequest)
			return
		}
		var old *store.ScheduledAction
		if body.ID != "" {
			if old, err = s.store.GetScheduledAction(r.Context(), body.ID); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		next, err = onceNextRun(old != nil && onceSpent(old.Kind, old.RunAt, old.LastRunAt), old != nil && !old.Enabled, body.Enabled, body.RunAt)
		if err != nil {
			writeHTTPError(w, err)
			return
		}
	}
	body.NextRunAt = next

	if body.ID == "" {
		body.ID = idgen.New("sch-")
	}
	// Whoever saves it is its author from now on: it fires, and each ring of
	// its rollouts is checked, with that person's rights.
	body.CreatedBy = auth.CurrentUser(r.Context()).Username

	out, err := s.store.UpsertScheduledAction(r.Context(), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{
		Action: "schedule.save", Actor: auth.CurrentUser(r.Context()).Username,
		Target: out.Name, Severity: "notice",
		Detail: map[string]any{"package": pkg.Name, "kind": out.Kind, "next": out.NextRunAt, "timezone": out.Timezone, "plan_id": out.PlanID, "wake_minutes": out.WakeMinutes},
	})
	writeJSONResponse(w, out)
}

// keepScheduleTargets gives an update that says nothing about targets the
// stored schedule's: none means the whole fleet.
func keepScheduleTargets(body, now *store.ScheduledAction) {
	if now != nil && body.AgentIDs == nil && body.GroupIDs == nil && body.TargetOS == "" && body.TargetSite == "" && body.TargetAgent == "" {
		body.AgentIDs, body.GroupIDs = now.AgentIDs, now.GroupIDs
		body.TargetOS, body.TargetSite, body.TargetAgent = now.TargetOS, now.TargetSite, now.TargetAgent
	}
}

func (s *Server) handleDeleteScheduledAction(w http.ResponseWriter, r *http.Request) {
	name := nameBefore(r, s.store.GetScheduledAction, func(x *store.ScheduledAction) string { return x.Name })
	if err := s.store.DeleteScheduledAction(r.Context(), r.PathValue("id")); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.auditDeleted(r, "schedule.delete", name)
	w.WriteHeader(http.StatusNoContent)
}

// runScheduledActionNowResponse is what POST /api/schedules/{id}/run
// answers.
type runScheduledActionNowResponse struct {
	RunID   string `json:"run_id"`
	Targets int    `json:"targets"`
}

// handleRunScheduledActionNow fires a schedule immediately without touching
// its cadence — the only honest way to find out whether it does what its
// author thinks before waiting a week to see.
func (s *Server) handleRunScheduledActionNow(w http.ResponseWriter, r *http.Request) {
	act, err := s.store.GetScheduledAction(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if act == nil {
		http.Error(w, "no such schedule", http.StatusNotFound)
		return
	}
	who := auth.CurrentUser(r.Context()).Username
	runID, targets, ferr := s.fireScheduledAction(context.WithoutCancel(r.Context()), *act, who)
	if ferr != nil {
		http.Error(w, ferr.Error(), http.StatusBadRequest)
		return
	}
	s.audit(context.WithoutCancel(r.Context()), auditEvent{Action: "schedule.run", Actor: who, Target: act.Name, Severity: "notice",
		Detail: map[string]any{"id": act.ID, "run_id": runID, "endpoints": targets}})
	writeJSONResponse(w, runScheduledActionNowResponse{RunID: runID, Targets: targets})
}

// fireScheduledAction resolves the schedule into a real deployment. Shared
// by the timer and the "run now" button so there is exactly one description
// of what firing means.
func (s *Server) fireScheduledAction(ctx context.Context, act store.ScheduledAction, who string) (string, int, error) {
	pkg, err := s.scheduledActionPackage(ctx, act)
	if err != nil {
		return "", 0, err
	}
	plan, release, err := s.scheduledActionPlan(ctx, act)
	if err != nil {
		return "", 0, err
	}
	defer release()

	// A rollout keeps the package's $(parameters) in place and its values
	// apart, sealed, because it outlives this call.
	template := *pkg
	// Parameters resolved at fire time, not at save time: a package's
	// declared defaults may have changed since, and the schedule should run
	// what the package means today.
	if len(pkg.Parameters) > 0 {
		values, perr := resolveParameters(pkg.Parameters, act.Parameters)
		if perr != nil {
			return "", 0, perr
		}
		substituted := make(map[string]store.SoftwareOps, len(pkg.Commands))
		for os, ops := range pkg.Commands {
			substituted[os] = store.SoftwareOps{
				Install: substituteParameters(ops.Install, values),
				Update:  substituteParameters(ops.Update, values),
				Remove:  substituteParameters(ops.Remove, values),
			}
		}
		pkg.Commands = substituted
	}

	targets, err := s.scheduledActionTargets(ctx, act, *pkg, false)
	if err != nil {
		return "", 0, err
	}
	if len(targets) == 0 {
		return "", 0, errNoTargets
	}
	// Access control at every firing, not only when the schedule was saved:
	// an unattended run acts with its author's management rights and content
	// sets (which may have shrunk since), and inside the deploy action group,
	// which binds everyone. A schedule whose author is gone does not run.
	pctx := ctx
	if auth.CurrentUser(ctx) == nil {
		var ok bool
		if pctx, ok, err = s.endpointActionAuthor(ctx, act.CreatedBy); err != nil {
			return "", 0, err
		} else if !ok {
			return "", 0, scheduleError("The schedule's author no longer exists or is inactive; save it again under an active account")
		}
	}
	if allowed, cerr := s.contentAllowed(pctx, "packages", pkg.ID); cerr != nil {
		return "", 0, cerr
	} else if !allowed {
		return "", 0, scheduleError("The package is no longer in a content set the schedule's author holds")
	}
	if plan != nil {
		// The first ring would find this too, but only once the run and a
		// halted rollout are on record.
		if perm, perr := s.missingDeployPermission(pctx, act.OverrideWindows); perr != nil {
			return "", 0, perr
		} else if perm != "" {
			return "", 0, scheduleError("The schedule's author no longer has the " + perm + " permission")
		}
	}
	ids := make([]string, 0, len(targets))
	for _, t := range targets {
		ids = append(ids, t.AgentID)
	}
	kept, dropped, err := s.narrowTargets(pctx, "deploy", ids)
	if err != nil {
		return "", 0, err
	}
	if dropped > 0 {
		keep := map[string]bool{}
		for _, id := range kept {
			keep[id] = true
		}
		narrowed := targets[:0:0]
		for _, t := range targets {
			if keep[t.AgentID] {
				narrowed = append(narrowed, t)
			}
		}
		targets = narrowed
		s.logger.Info("scheduled action targets narrowed by access control", "schedule", act.Name, "dropped", dropped)
		if len(targets) == 0 {
			return "", 0, errNoTargets
		}
	}

	if pkg.DeployRevision != "" {
		rev, e := s.store.GetDeployRevision(ctx, pkg.DeployRevision)
		if e != nil {
			return "", 0, e
		}
		if rev == nil || !rev.Published || rev.Retired || rev.PackageID != pkg.ID {
			return "", 0, errPackageGone
		}
		agents, e := s.store.ListAgents(ctx, s.staleAfter())
		if e != nil {
			return "", 0, e
		}
		runID := idgen.New("run-")
		jobs := []proto.DeployJob{}
		// An endpoint that cannot be planned for is left out, as when a
		// person deploys: one of them must not cost the others their run.
		skipped, why := []string{}, error(nil)
		planCtx := withRunMemo(ctx)
		for _, target := range targets {
			for _, agent := range agents {
				if target.AgentID != agent.AgentID {
					continue
				}
				job, e := s.planDeploy(planCtx, *pkg, *rev, agent, deployRequest{Operation: act.Operation, Parameters: act.Parameters,
					AllowReboot: act.AllowReboot, ForceRemove: act.ForceRemove, ExpireSeconds: act.ExpireSeconds, OverrideWindows: act.OverrideWindows})
				if e != nil {
					skipped = append(skipped, agent.Hostname+": "+e.Error())
					if why == nil {
						why = e
					}
					continue
				}
				job.RunID = runID
				jobs = append(jobs, job)
			}
		}
		if len(jobs) == 0 && why != nil {
			return "", 0, why
		}
		if len(skipped) > 0 {
			s.scheduleSkipped(ctx, act, runID, skipped)
		}
		e = s.store.CreateDeployRun(ctx, store.PatchJobRun{ID: runID, TargetDesc: describeScheduleTarget(act), ScheduleName: act.Name, TriggeredBy: who, NotifyOnFinish: act.NotifyOnFinish}, jobs, plan != nil)
		ids := make([]string, 0, len(jobs))
		for _, j := range jobs {
			ids = append(ids, j.AgentID)
		}
		if e == nil && plan != nil {
			if _, e = s.startSoftwareRollout(ctx, softwareRolloutParams{RunID: runID, PackageID: pkg.ID, PackageName: pkg.Name,
				Operation: act.Operation, RevisionID: rev.ID, RequestedBy: who, OverrideWindows: act.OverrideWindows, NotifyMessageID: act.NotifyMessageID},
				*plan, scheduleRolloutRow(pctx, act), ids, nil, nil); e != nil {
				if ce := s.store.CancelHeldDeployJobs(ctx, runID, "The rollout could not be started"); ce != nil {
					s.logger.Warn("cancel held jobs failed", "run_id", runID, "error", ce)
				}
			}
		}
		if e == nil && plan == nil {
			s.sendDeployNotice(ctx, act.NotifyMessageID, ids, who, act.Name)
		}
		return runID, len(jobs), e
	}
	runID := idgen.New("run-")
	if err := s.store.RecordPatchJobRun(ctx, store.PatchJobRun{
		ID: runID, TargetDesc: describeScheduleTarget(act), AgentCount: len(targets),
		ScheduleName: act.Name, TriggeredBy: who, NotifyOnFinish: act.NotifyOnFinish,
	}); err != nil {
		s.logger.Warn("record scheduled action run failed", "error", err)
	}
	ids = ids[:0]
	for _, t := range targets {
		ids = append(ids, t.AgentID)
	}
	expiry := act.ExpireSeconds
	if expiry == 0 {
		expiry = pkg.ExpireSeconds
	}
	if plan != nil {
		if _, err := s.startSoftwareRollout(ctx, softwareRolloutParams{RunID: runID, PackageID: pkg.ID, PackageName: pkg.Name,
			Operation: act.Operation, RequestedBy: who, OverrideWindows: act.OverrideWindows, ExpireSeconds: expiry, NotifyMessageID: act.NotifyMessageID},
			*plan, scheduleRolloutRow(pctx, act), ids, &template, act.Parameters); err != nil {
			s.dropUnstartedRun(ctx, runID, pkg.Name, who, err)
			return "", 0, err
		}
		return runID, len(targets), nil
	}
	s.sendDeployNotice(ctx, act.NotifyMessageID, ids, who, act.Name)
	go s.runSoftwareDeployment(ctx, *pkg, act.Operation, targets, runID, who, act.OverrideWindows, expiry)
	return runID, len(targets), nil
}

// scheduledActionPackage is the package a firing would deploy, at the
// version the schedule names.
func (s *Server) scheduledActionPackage(ctx context.Context, act store.ScheduledAction) (*store.SoftwarePackage, error) {
	pkg, err := s.store.GetSoftwarePackage(ctx, act.PackageID)
	if err != nil {
		return nil, err
	}
	if pkg == nil {
		return nil, errPackageGone
	}
	if pkg.DeployRevision == "" {
		if !pkg.Enabled {
			return nil, scheduleError(disabledPackage(*pkg))
		}
		return pkg, nil
	}
	pinned := !act.FollowLatest && act.RevisionID != ""
	id := pkg.DeployRevision
	if pinned {
		id = act.RevisionID
	}
	rev, err := s.store.GetDeployRevision(ctx, id)
	if err != nil {
		return nil, err
	}
	if rev == nil || !rev.Published || rev.Retired || rev.PackageID != pkg.ID {
		return nil, scheduleError("Selected package version is unavailable or retired; update the schedule reference")
	}
	if pinned {
		pkg.DeployRevision = rev.ID
		pkg.DeployDefinition = &rev.Definition
	}
	return pkg, nil
}

// scheduledActionTargets are the endpoints a schedule reaches with pkg now:
// the online ones, or with offline those that are not online as well.
func (s *Server) scheduledActionTargets(ctx context.Context, act store.ScheduledAction, pkg store.SoftwarePackage, offline bool) ([]applicabilityRow, error) {
	rows, _, err := s.applicability(ctx, pkg)
	if err != nil {
		return nil, err
	}
	// Hand-picked endpoints and groups (groups resolved now, at firing, so
	// membership changes since the schedule was saved are followed). A
	// deleted group has no members and still counts as picked, so it reaches
	// nobody rather than everybody.
	var picked map[string]bool
	if len(act.AgentIDs) > 0 || len(act.GroupIDs) > 0 {
		picked = map[string]bool{}
		for _, id := range act.AgentIDs {
			picked[id] = true
		}
		if len(act.GroupIDs) > 0 {
			members, err := s.groupMembers(ctx, act.GroupIDs)
			if err != nil {
				return nil, err
			}
			for _, id := range members {
				picked[id] = true
			}
		}
	}
	var targets []applicabilityRow
	for _, row := range rows {
		if !row.Online && !offline {
			continue
		}
		if picked != nil && !picked[row.AgentID] {
			continue
		}
		if act.TargetOS != "" && row.OS != act.TargetOS {
			continue
		}
		if act.TargetSite != "" && row.Site != act.TargetSite {
			continue
		}
		if act.TargetAgent != "" && row.AgentID != act.TargetAgent {
			continue
		}
		if !operationApplies(pkg, act.Operation, row.State) {
			continue
		}
		// Counted, it would be left out when the commands are sent, and the
		// run would say it had more endpoints than it ever has results for.
		if pkg.DeployRevision == "" && !hasCommandFor(pkg, row.OS, act.Operation) {
			continue
		}
		targets = append(targets, row)
	}
	return targets, nil
}

// scheduledActionWaking is the wake-first step (wake_first.go) of a software
// schedule. A firing that will be refused wakes nobody.
func (s *Server) scheduledActionWaking(ctx context.Context, act store.ScheduledAction) bool {
	return s.wakeBeforeFiring(ctx, wakeFirst{
		What: "software schedule", Name: act.Name, Source: "software_schedule", Author: act.CreatedBy, Module: "deploy",
		Minutes: act.WakeMinutes, DueAt: act.NextRunAt, StartedAt: act.WakeStartedAt,
		Targets: func(author context.Context) ([]string, error) {
			pkg, err := s.scheduledActionPackage(ctx, act)
			if err != nil {
				return nil, err
			}
			_, release, err := s.scheduledActionPlan(ctx, act)
			if err != nil {
				return nil, err
			}
			release()
			if ok, err := s.contentAllowed(author, "packages", pkg.ID); err != nil || !ok {
				return nil, err
			}
			rows, err := s.scheduledActionTargets(ctx, act, *pkg, true)
			var ids []string
			for _, row := range rows {
				ids = append(ids, row.AgentID)
			}
			return ids, err
		},
		Started: func(at time.Time) (bool, error) {
			return s.store.SetScheduledActionWakeStarted(ctx, act.ID, act.NextRunAt, at)
		},
	})
}

// scheduleRolloutRow ties a rollout to the schedule that started it and to
// the person it acts for: the schedule's author, or whoever ran it now.
func scheduleRolloutRow(author context.Context, act store.ScheduledAction) store.RingRollout {
	return store.RingRollout{SourceID: act.ID, SourceName: act.Name, CreatedBy: auth.CurrentUser(author).Username}
}

// scheduledActionPlan is the plan a firing rolls out through, nil for one
// that goes out all at once. It never falls back from the first to the
// second: a plan that is gone, or a rollout from an earlier firing that is
// still running or halted, refuses the firing. A schedule without a plan is
// asked about its rollout too, because its plan may have been taken off
// while one was halted. release lets the next firing in.
func (s *Server) scheduledActionPlan(ctx context.Context, act store.ScheduledAction) (plan *store.DeploymentPlan, release func(), err error) {
	// Two firings at once would both find no open rollout. The unique index
	// stops the second, but only after its run is on record.
	guard := "schedule-fire:" + act.ID
	if !s.runs.claim(guard) {
		return nil, nil, scheduleError("this schedule is already being run")
	}
	unclaim := func() { s.runs.release(guard) }
	defer func() {
		if err != nil {
			unclaim()
		}
	}()
	open, err := s.store.OpenRingRollout(ctx, "software", act.ID)
	if err != nil {
		return nil, nil, err
	}
	if open != nil {
		return nil, nil, scheduleError(fmt.Sprintf("its rollout from %s is still %s; resume or abort it first",
			open.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), open.Status))
	}
	if act.PlanID == "" {
		return nil, unclaim, nil
	}
	if plan, err = s.store.GetDeploymentPlan(ctx, act.PlanID); err != nil {
		return nil, nil, err
	}
	if plan == nil || len(plan.Rings) == 0 {
		return nil, nil, scheduleError("its rollout plan no longer exists; edit the schedule and choose another")
	}
	return plan, unclaim, nil
}

func describeScheduleTarget(a store.ScheduledAction) string {
	parts := []string{}
	if a.TargetOS != "" {
		parts = append(parts, "os="+a.TargetOS)
	}
	if a.TargetSite != "" {
		parts = append(parts, "site="+a.TargetSite)
	}
	if a.TargetAgent != "" {
		parts = append(parts, "device")
	}
	if n := len(a.AgentIDs); n > 0 {
		parts = append(parts, fmt.Sprintf("%d endpoint(s)", n))
	}
	if n := len(a.GroupIDs); n > 0 {
		parts = append(parts, fmt.Sprintf("%d group(s)", n))
	}
	if len(parts) == 0 {
		return "scheduled: all applicable endpoints"
	}
	return "scheduled: " + strings.Join(parts, ", ")
}

// scheduledActionLoop fires due schedules once a minute, mirroring the patch
// scheduler rather than inventing a second cadence.
func (s *Server) scheduledActionLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runDueScheduledActions(ctx)
		}
	}
}

func (s *Server) runDueScheduledActions(ctx context.Context) {
	due, err := s.store.DueScheduledActions(ctx, time.Now().UTC())
	if err != nil {
		s.logger.Warn("could not load due scheduled actions", "error", err)
		return
	}
	for _, d := range due {
		// Read again: the schedules before this one can take minutes, and it
		// may have been edited, paused or deleted meanwhile.
		current, err := s.store.GetScheduledAction(ctx, d.ID)
		if err != nil {
			s.logger.Warn("read due schedule failed", "id", d.ID, "error", err)
			continue
		}
		if current == nil || !current.Enabled || current.NextRunAt == nil || current.NextRunAt.After(time.Now()) {
			continue
		}
		act := *current
		if s.scheduledActionWaking(ctx, act) {
			continue
		}
		// The next run is written BEFORE firing. If the deployment or the
		// process dies midway, the schedule has still moved on — the
		// alternative is a schedule that re-fires every minute forever
		// because it never got to record that it ran.
		now := time.Now().UTC()
		var next *time.Time
		if act.Kind != "once" {
			if n, cerr := maintenance.NextRun(act.Kind, act.TimeOfDay, act.Weekday, act.Timezone, now); cerr == nil {
				next = n
			}
		}
		booked, err := s.store.MarkScheduledActionRun(ctx, act.ID, act.NextRunAt, now, next)
		if err != nil {
			s.logger.Warn("could not advance schedule", "id", act.ID, "error", err)
			continue
		}
		if !booked {
			continue // edited since it was read; the edit decides when it runs
		}

		runID, targets, ferr := s.fireScheduledAction(ctx, act, "schedule: "+act.Name)
		if ferr != nil {
			// A repeating schedule that matched nothing is normal and quiet;
			// anything else is worth telling somebody, since nobody is watching.
			if ferr == errNoTargets {
				s.logger.Info("scheduled action matched no endpoints", "schedule", act.Name)
				if act.Kind == "once" {
					// It has no next time to reach them, and is off now.
					s.notify(ctx, "warning", "Schedule", "Scheduled action reached no endpoint: "+act.Name,
						"None of its endpoints was online, within its author's reach and in need of it. It runs once; give it a new time to try again.", "/software#schedules")
				}
				continue
			}
			s.logger.Error("scheduled action failed to fire", "schedule", act.Name, "error", ferr)
			s.audit(ctx, auditEvent{Action: "schedule.skipped", Actor: "system", Target: act.Name, Severity: "warning",
				Detail: map[string]any{"id": act.ID, "plan_id": act.PlanID, "reason": ferr.Error()}})
			s.notify(ctx, "warning", "Schedule", "Scheduled action could not run",
				act.Name+": "+ferr.Error(), "/software#schedules")
			continue
		}
		s.logger.Info("scheduled action fired", "schedule", act.Name, "run_id", runID, "targets", targets)
	}
}

// scheduleSkipped records the endpoints a firing left out and why. Nobody is
// watching a schedule, and its run only lists the endpoints it has.
func (s *Server) scheduleSkipped(ctx context.Context, act store.ScheduledAction, runID string, skipped []string) {
	s.logger.Warn("scheduled action left endpoints out", "schedule", act.Name, "run_id", runID, "count", len(skipped))
	s.audit(ctx, auditEvent{Action: "schedule.endpoints_skipped", Actor: "system", Target: act.Name, Severity: "warning",
		Detail: map[string]any{"id": act.ID, "run_id": runID, "count": len(skipped), "skipped": skipped[:min(len(skipped), 50)]}})
	s.notify(ctx, "warning", "Schedule", fmt.Sprintf("Scheduled action left out %d endpoint(s)", len(skipped)),
		safeTruncate(act.Name+": "+strings.Join(skipped, "; "), 300), "/software?run="+url.QueryEscape(runID)+"#deployments")
}

type scheduleError string

func (e scheduleError) Error() string { return string(e) }

const (
	errNoTargets   = scheduleError("no online endpoint currently matches this schedule")
	errPackageGone = scheduleError("the package this schedule refers to no longer exists")
)

// cleanIDs trims, drops empties and de-duplicates a list of IDs.
func cleanIDs(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, id := range in {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
