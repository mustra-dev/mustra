package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/maintenance"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// HTTP surface for Playbooks. Reading is open to any signed-in user;
// authoring and running take deploy.manage, because a playbook is a
// sequence of the most consequential things mustra can do and the schedule
// makes it unattended.

// listPlaybooksResponse is what GET /api/playbooks answers.
type listPlaybooksResponse struct {
	Playbooks []store.Playbook `json:"playbooks"`
	// The newest 100 runs.
	Runs []store.PlaybookRun `json:"runs"`
	// How many runs are recorded, listed or not.
	RunsTotal int `json:"runs_total"`
}

func (s *Server) handleListPlaybooks(w http.ResponseWriter, r *http.Request) {
	playbooks, err := s.store.ListPlaybooks(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	runs, err := s.store.ListPlaybookRuns(r.Context(), 100)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	total, err := s.store.CountPlaybookRuns(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listPlaybooksResponse{Playbooks: playbooks, Runs: runs, RunsTotal: total})
}

// playbookResponse is what GET /api/playbooks/{id}, POST /api/playbooks
// and PUT /api/playbooks/{id} answer.
type playbookResponse struct {
	Playbook *store.Playbook `json:"playbook"`
}

func (s *Server) handleGetPlaybook(w http.ResponseWriter, r *http.Request) {
	pb, err := s.store.GetPlaybook(r.Context(), r.PathValue("id"))
	if err != nil || pb == nil {
		http.Error(w, "no such playbook", http.StatusNotFound)
		return
	}
	writeJSONResponse(w, playbookResponse{Playbook: pb})
}

// listPlaybookRunsResponse is what GET /api/playbooks/runs answers.
type listPlaybookRunsResponse struct {
	Runs []store.PlaybookRun `json:"runs"`
}

func (s *Server) handleListPlaybookRuns(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.store.ListPlaybookRuns(r.Context(), limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listPlaybookRunsResponse{Runs: runs})
}

// getPlaybookRunResponse is what GET /api/playbooks/runs/{id} answers.
type getPlaybookRunResponse struct {
	Results []store.PlaybookStepResult `json:"results"`
	Run     *store.PlaybookRun         `json:"run"`
}

// handleGetPlaybookRun is what the live view polls: the run, its copied
// steps, and every per-endpoint result recorded so far.
func (s *Server) handleGetPlaybookRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetPlaybookRun(r.Context(), r.PathValue("id"))
	if err != nil || run == nil {
		http.Error(w, "no such run", http.StatusNotFound)
		return
	}
	results, err := s.store.ListPlaybookStepResults(r.Context(), run.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, getPlaybookRunResponse{Run: run, Results: results})
}

type playbookRequest struct {
	ID          string `json:"id"`
	Name        string `json:"name" api:"required"`
	Description string `json:"description"`
	// OS and GroupID say which endpoints the playbook runs on; empty is
	// every system and every endpoint. An update that leaves one out keeps
	// what the playbook has.
	OS           *string        `json:"os"`
	GroupID      *string        `json:"group_id"`
	Enabled      *bool          `json:"enabled"`
	Steps        []playbookStep `json:"steps" api:"required"`
	ScheduleKind string         `json:"schedule_kind"`
	TimeOfDay    string         `json:"time_of_day"`
	Weekday      *int           `json:"weekday"`
	// Timezone is the IANA name of the zone time_of_day and weekday are in,
	// such as Europe/Berlin. A request with a time_of_day and no timezone
	// means UTC.
	Timezone string `json:"timezone,omitempty"`
	// WakeMinutes, 0 (off) to 60, makes each scheduled run wake the
	// playbook's offline targets with Wake-on-LAN first and start that many
	// minutes later. The wake is done with the management rights of whoever
	// saved the playbook and needs endpoints.wake. Run now and triggers do
	// not wake anything.
	WakeMinutes int `json:"wake_minutes,omitempty"`
}

func (s *Server) handleSavePlaybook(w http.ResponseWriter, r *http.Request) {
	var req playbookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	// The path wins when there is one. PUT /…/{id} with an id-less body used
	// to mint a fresh object rather than update the one addressed, and with
	// a mismatched body id it updated a different one.
	if id := r.PathValue("id"); id != "" {
		req.ID = id
	}
	if err := checkClientID("playbook", req.ID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		http.Error(w, "a playbook needs a name", http.StatusBadRequest)
		return
	}
	var existing *store.Playbook
	if req.ID != "" {
		var err error
		if existing, err = s.store.GetPlaybook(r.Context(), req.ID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if req.GroupID == nil && existing != nil && existing.GroupDeleted {
		http.Error(w, "this playbook's computer group was deleted: name another in group_id, or send it empty for every endpoint", http.StatusBadRequest)
		return
	}
	targetOS, groupID := playbookTargeting(existing, req.OS, req.GroupID)
	if !enforcePlatforms[targetOS] {
		http.Error(w, "platform must be blank, linux, windows or darwin", http.StatusBadRequest)
		return
	}
	steps, err := s.validatePlaybookSteps(r, req.Steps, targetOS)
	if err != nil {
		var lookup errStepLookup
		if errors.As(err, &lookup) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.playbookContent(r.Context(), steps); err != nil {
		writeHTTPError(w, err)
		return
	}
	if groupID != "" {
		g, gerr := s.store.GetComputerGroup(r.Context(), groupID)
		if gerr != nil {
			http.Error(w, gerr.Error(), http.StatusInternalServerError)
			return
		}
		if g == nil {
			http.Error(w, "no such computer group", http.StatusBadRequest)
			return
		}
	}

	if playbookStepsQuarantine(steps) {
		if req.ScheduleKind != "" && req.ScheduleKind != "none" {
			http.Error(w, "a playbook that quarantines endpoints only runs when a person or a finding trigger starts it: remove the schedule", http.StatusBadRequest)
			return
		}
		if existing != nil {
			triggers, terr := s.store.ListPlaybookTriggers(r.Context())
			if terr != nil {
				http.Error(w, terr.Error(), http.StatusInternalServerError)
				return
			}
			for _, t := range triggers {
				if t.PlaybookID == existing.ID && t.Kind != store.TriggerFinding {
					http.Error(w, "a playbook that quarantines endpoints only runs when a person or a finding trigger starts it: delete its event and webhook triggers first", http.StatusBadRequest)
					return
				}
			}
		}
	}

	zone, err := maintenance.Zone(req.Timezone)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var next *time.Time
	if req.ScheduleKind == maintenance.Once {
		// NextRun takes it, and leaves the time to a run_at this has none of.
		http.Error(w, "schedule_kind must be daily or weekly, or empty to run it only by hand", http.StatusBadRequest)
		return
	}
	if req.ScheduleKind != "" && req.ScheduleKind != "none" {
		next, err = maintenance.NextRun(req.ScheduleKind, req.TimeOfDay, req.Weekday, zone, time.Now().UTC())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	} else {
		req.ScheduleKind, req.TimeOfDay, req.Weekday, req.WakeMinutes, zone = "", "", nil, 0, "UTC"
	}
	if !s.requireWakeFirst(w, r, req.WakeMinutes) {
		return
	}

	encoded, err := json.Marshal(steps)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req.ID == "" {
		req.ID = idgen.New("pb-")
	}
	who := auth.CurrentUser(r.Context()).Username
	// Left out, one that was switched off stays off.
	enabled := existing == nil || existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	if err := s.store.UpsertPlaybook(r.Context(), store.Playbook{
		ID: req.ID, Name: req.Name, Description: strings.TrimSpace(req.Description),
		OS: targetOS, GroupID: groupID, Steps: encoded, Enabled: enabled,
		ScheduleKind: req.ScheduleKind, TimeOfDay: req.TimeOfDay, Weekday: req.Weekday, Timezone: zone,
		WakeMinutes: req.WakeMinutes, UpdatedBy: who,
	}, next); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	action := "playbook.update"
	if existing == nil {
		action = "playbook.create"
	}
	s.audit(r.Context(), auditEvent{
		Action: action, Actor: who, Target: req.Name,
		Detail: map[string]any{"steps": len(steps), "schedule": req.ScheduleKind, "timezone": zone,
			"platform": targetOS, "group": groupID, "enabled": enabled, "wake_minutes": req.WakeMinutes},
	})
	saved, _ := s.store.GetPlaybook(r.Context(), req.ID)
	writeJSONResponse(w, playbookResponse{Playbook: saved})
}

// playbookTargeting is what a save sets a playbook's platform and group to:
// what it names, or for one it leaves out what the stored playbook has.
func playbookTargeting(stored *store.Playbook, os, groupID *string) (string, string) {
	var o, g string
	if stored != nil {
		o, g = stored.OS, stored.GroupID
	}
	if os != nil {
		o = *os
	}
	if groupID != nil {
		g = *groupID
	}
	return o, g
}

var playbookRunIf = map[string]bool{"": true, "always": true, "previous_succeeded": true, "previous_failed": true}
var playbookOnFailure = map[string]bool{"": true, "stop": true, "continue": true}
var playbookOperations = map[string]bool{"": true, "install": true, "update": true, "remove": true, "run": true}

// errStepLookup is a step whose reference could not be read: the database's
// trouble, not a mistake in the playbook.
type errStepLookup struct{ error }

func (e errStepLookup) Unwrap() error { return e.error }

// validatePlaybookSteps refuses the steps that would fail at 3am rather
// than at save time. Every reference is resolved now, because a step
// pointing at a package somebody deleted last week is a run that stops
// halfway through with a confusing message.
func (s *Server) validatePlaybookSteps(r *http.Request, steps []playbookStep, targetOS ...string) ([]playbookStep, error) {
	if len(steps) == 0 {
		return nil, fmt.Errorf("a playbook needs at least one step")
	}
	for i := range steps {
		st := &steps[i]
		st.Name = strings.TrimSpace(st.Name)
		if st.ID == "" {
			st.ID = idgen.New("pbs-")
		}
		if err := checkClientID(st.label(i)+": step", st.ID); err != nil {
			return nil, err
		}
		if !playbookRunIf[st.RunIf] {
			return nil, fmt.Errorf("%s: run_if must be always, previous_succeeded or previous_failed", st.label(i))
		}
		if !playbookOnFailure[st.OnFailure] {
			return nil, fmt.Errorf("%s: on_failure must be stop or continue", st.label(i))
		}
		switch st.Kind {
		case "package":
			if !playbookOperations[st.Operation] {
				return nil, fmt.Errorf("%s: operation must be install, update or remove", st.label(i))
			}
			if st.PackageID == "" {
				return nil, fmt.Errorf("%s: choose a package", st.label(i))
			}
			pkg, err := s.store.GetSoftwarePackage(r.Context(), st.PackageID)
			if err != nil {
				return nil, errStepLookup{fmt.Errorf("%s: %w", st.label(i), err)}
			}
			if pkg == nil {
				return nil, fmt.Errorf("%s: no such package", st.label(i))
			}
			if pkg.DeployRevision != "" {
				if st.Operation == "" {
					if pkg.Kind == store.KindAction {
						st.Operation = "run"
					} else {
						st.Operation = "install"
					}
				}
				if st.RevisionID == "" || st.FollowLatest {
					st.RevisionID = pkg.DeployRevision
				}
				rev, e := s.store.GetDeployRevision(r.Context(), st.RevisionID)
				if e != nil {
					return nil, errStepLookup{fmt.Errorf("%s: %w", st.label(i), e)}
				}
				if rev == nil || !rev.Published || rev.Retired || rev.PackageID != pkg.ID {
					return nil, fmt.Errorf("%s: select an active published version", st.label(i))
				}
				if e = validateRevisionInputs(rev.Definition, st.Operation, func() string {
					if len(targetOS) > 0 {
						return targetOS[0]
					}
					return ""
				}(), st.Params); e != nil {
					return nil, e
				}
			} else if _, err := resolveParameters(pkg.Parameters, st.Params); err != nil {
				return nil, fmt.Errorf("%s: %w", st.label(i), err)
			}
		case "patch":
			// Nothing to configure — it applies whatever is pending.
		case "notify":
			if st.MessageID == "" {
				return nil, fmt.Errorf("%s: choose a message", st.label(i))
			}
			msg, err := s.store.GetEUNMessage(r.Context(), st.MessageID)
			if err != nil {
				return nil, errStepLookup{fmt.Errorf("%s: %w", st.label(i), err)}
			}
			if msg == nil {
				return nil, fmt.Errorf("%s: no such message", st.label(i))
			}
		case "enforce":
			p, err := s.store.GetEnforcePolicy(r.Context(), st.PolicyID)
			if err != nil {
				return nil, errStepLookup{fmt.Errorf("%s: %w", st.label(i), err)}
			}
			if p == nil {
				return nil, fmt.Errorf("%s: no such enforce policy", st.label(i))
			}
		case "check":
			var rules []string
			for _, rule := range st.Rules {
				if rule = strings.TrimSpace(rule); rule != "" {
					rules = append(rules, rule)
				}
			}
			if len(rules) == 0 {
				return nil, fmt.Errorf("%s: a check with no rules gates nothing", st.label(i))
			}
			st.Rules = rules
			switch strings.ToLower(strings.TrimSpace(st.Condition)) {
			case "", "all", "any", "none":
			default:
				return nil, fmt.Errorf("%s: condition must be all, any or none", st.label(i))
			}
		case "wait":
			if st.WaitSeconds <= 0 && !st.WaitForOnline {
				return nil, fmt.Errorf("%s: a wait needs a duration, or to wait for the endpoint to check in", st.label(i))
			}
			if st.WaitSeconds < 0 {
				return nil, fmt.Errorf("%s: a wait cannot be negative", st.label(i))
			}
		case "quarantine":
			if err := s.validateQuarantineStep(r, st, st.label(i)); err != nil {
				return nil, err
			}
		case "approval":
			// A gate that is last in the playbook approves nothing: every
			// endpoint stops there, somebody is asked, and whatever they
			// say the run has no steps left to take. Better to be told now
			// than to find out when the approval comes back.
			if i == len(steps)-1 {
				return nil, fmt.Errorf("%s: an approval is the last step, so there is nothing for it to gate", st.label(i))
			}
			if st.ApprovalHours < 0 || st.ApprovalHours > approvalMaxHours {
				return nil, fmt.Errorf("%s: give up after between 1 and %d hours", st.label(i), approvalMaxHours)
			}
			st.ApprovalReason = strings.TrimSpace(st.ApprovalReason)
		default:
			return nil, fmt.Errorf("%s: unknown step kind %q", st.label(i), st.Kind)
		}
	}
	return steps, nil
}

// deletePlaybookResponse is what DELETE /api/playbooks/{id} answers.
type deletePlaybookResponse struct {
	Deleted string `json:"deleted"`
}

func (s *Server) handleDeletePlaybook(w http.ResponseWriter, r *http.Request) {
	pb, _ := s.store.GetPlaybook(r.Context(), r.PathValue("id"))
	if pb == nil {
		http.Error(w, "no such playbook", http.StatusNotFound)
		return
	}
	if err := s.store.DeletePlaybook(r.Context(), pb.ID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{
		Action: "playbook.delete", Actor: auth.CurrentUser(r.Context()).Username,
		Target: pb.Name, Severity: "notice",
	})
	writeJSONResponse(w, deletePlaybookResponse{Deleted: pb.Name})
}

// runPlaybookRequest is the optional body of POST /api/playbooks/{id}/run.
type runPlaybookRequest struct {
	// AgentIDs restricts this run to these endpoints, among those the
	// playbook's own targeting reaches, as a fix from a triage item does.
	// It only narrows: an endpoint the playbook does not target is not
	// added, and once the playbook's group is deleted it reaches nothing.
	// Every one must be in inventory; one that is left out (offline,
	// retired, another operating system, or not targeted) is named in the
	// answer. Omitted, the run reaches every endpoint the playbook targets.
	AgentIDs []string `json:"agent_ids,omitempty"`
}

// runPlaybookResponse is what POST /api/playbooks/{id}/run answers.
type runPlaybookResponse struct {
	Endpoints int    `json:"endpoints"`
	Playbook  string `json:"playbook"`
	RunID     string `json:"run_id"`
	// Skipped names the endpoints of agent_ids that were left out, and why.
	Skipped []string `json:"skipped,omitempty"`
}

// idSet is ids as a set, or nil when there are none: nil means "no
// restriction" to the callers that take one.
func idSet(ids []string) map[string]bool {
	if len(ids) == 0 {
		return nil
	}
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func (s *Server) handleRunPlaybook(w http.ResponseWriter, r *http.Request) {
	// No body runs the playbook on its own targets, as it always has.
	var req runPlaybookRequest
	if r.ContentLength != 0 && r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	pb, err := s.store.GetPlaybook(r.Context(), r.PathValue("id"))
	if err != nil || pb == nil {
		http.Error(w, "no such playbook", http.StatusNotFound)
		return
	}
	if err := s.requireQuarantineToRun(r, *pb); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	var steps []playbookStep
	_ = json.Unmarshal(pb.Steps, &steps) // the launch says what is wrong with them
	if err := s.playbookContent(r.Context(), steps); err != nil {
		writeHTTPError(w, err)
		return
	}
	who := auth.CurrentUser(r.Context()).Username
	// Resolve the targeting first so access control and any approval see
	// the endpoints this run would actually reach.
	var planned []store.AgentRecord
	var skipped []string
	if len(req.AgentIDs) > 0 {
		planned, skipped, err = s.namedPlaybookTargets(r.Context(), *pb, req.AgentIDs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(planned) == 0 {
			http.Error(w, "none of those endpoints is an online endpoint this playbook targets: "+strings.Join(skipped, "; "), http.StatusBadRequest)
			return
		}
	} else if planned, err = s.playbookTargets(r.Context(), *pb); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Said now: parked for approval, it would run on whatever is online by
	// then, which nobody approved.
	if len(planned) == 0 {
		http.Error(w, errPlaybookNoTargets.Error(), http.StatusBadRequest)
		return
	}
	plannedIDs := make([]string, 0, len(planned))
	for _, a := range planned {
		plannedIDs = append(plannedIDs, a.AgentID)
	}
	if !s.checkTargets(w, r, "playbooks", plannedIDs) {
		return
	}
	// The body is what an approval replays, so a run on named endpoints
	// stays on those endpoints when it is approved, and is narrowed again
	// against the playbook's targeting as it stands then.
	if s.requireApproval(w, r, "playbooks", "playbooks.run",
		fmt.Sprintf("run playbook %s on %d endpoint(s)", pb.Name, len(plannedIDs)), plannedIDs, req) {
		return
	}
	// Launch re-resolves the playbook's targets and keeps only these, so an
	// endpoint that left the group in between is not reached either.
	var only map[string]bool
	if len(req.AgentIDs) > 0 {
		only = idSet(plannedIDs)
	}
	runID, targets, err := s.launchPlaybookOn(r.Context(), *pb, who, only)
	if err != nil {
		// A conflict, not a bad request: nothing about the call was wrong,
		// and trying again once the current run finishes is the right move.
		code := http.StatusBadRequest
		if strings.Contains(err.Error(), "already running") {
			code = http.StatusConflict
		}
		http.Error(w, err.Error(), code)
		return
	}
	writeJSONResponse(w, runPlaybookResponse{
		RunID: runID, Endpoints: targets, Playbook: pb.Name, Skipped: skipped,
	})
}
