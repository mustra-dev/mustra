package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/maintenance"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Scheduled YARA scans: the scan POST /api/hunt/rules/scan starts, on the
// cadence, author's rights and maintenance windows other schedules use. To
// the endpoint it is an ordinary scan.

// yaraScanLost is when a scan that never reported stops counting as still
// running. A scan is capped at half an hour and an agent queues at most
// eight, so one this old was lost with its agent's process.
const yaraScanLost = 6 * time.Hour

// listYaraSchedulesResponse is what GET /api/hunt/rule-schedules answers.
type listYaraSchedulesResponse struct {
	Schedules []store.YaraSchedule `json:"schedules"`
}

func (s *Server) handleListYaraSchedules(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListYaraSchedules(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listYaraSchedulesResponse{Schedules: list})
}

// checkYaraSchedule validates a schedule as it is saved and works out its
// next run, so a mistake fails at the form and not at 03:00.
func (s *Server) checkYaraSchedule(ctx context.Context, y *store.YaraSchedule) error {
	bad := func(msg string) error { return httpError{http.StatusBadRequest, msg} }
	y.Name = strings.TrimSpace(y.Name)
	var err error
	if y.Paths, err = yaraScanPaths(y.Paths); err != nil {
		return err
	}
	y.RuleIDs, y.Exclude = cleanIDs(y.RuleIDs), cleanIDs(y.Exclude)
	y.AgentIDs, y.GroupIDs = cleanIDs(y.AgentIDs), cleanIDs(y.GroupIDs)
	if len(y.RuleIDs) > 0 {
		if _, err := s.yaraSpecs(ctx, y.RuleIDs, false); err != nil {
			return err
		}
	}
	picked := len(y.AgentIDs) + len(y.GroupIDs)
	switch {
	case y.AllEndpoints && picked > 0:
		return bad("choose every endpoint, or name endpoints and groups, not both")
	case !y.AllEndpoints && picked == 0:
		return bad("name the endpoints or groups to scan, or choose every endpoint (all_endpoints)")
	case len(y.AgentIDs) > 5000 || len(y.GroupIDs) > 200:
		return bad("too many targets for one schedule")
	}
	if y.TimeBudgetSeconds < 0 || y.TimeBudgetSeconds > yaraLimits.TimeBudgetCapSeconds {
		return bad(fmt.Sprintf("time_budget_seconds is at most %d", yaraLimits.TimeBudgetCapSeconds))
	}
	if y.MaxFileBytes < 0 || y.MaxFileBytes > yaraLimits.MaxFileBytesCap {
		return bad(fmt.Sprintf("max_file_bytes is at most %d", yaraLimits.MaxFileBytesCap))
	}
	if y.Timezone, err = maintenance.Zone(y.Timezone); err != nil {
		return bad(err.Error())
	}
	next, err := maintenance.NextRun(y.Kind, y.TimeOfDay, y.Weekday, y.Timezone, time.Now())
	if err != nil {
		return bad(err.Error())
	}
	if y.Kind == "once" {
		if y.RunAt == nil {
			return bad("a one-off schedule needs a date and time")
		}
		next = y.RunAt
	} else {
		y.RunAt = nil
	}
	y.NextRunAt = next
	return nil
}

func (s *Server) handleSaveYaraSchedule(w http.ResponseWriter, r *http.Request) {
	// A body without "enabled" does not switch it off: a new one is on, an
	// existing one stays as it is.
	enabled, err := enabledLeftOut(r, s.store.GetYaraSchedule, func(x *store.YaraSchedule) bool { return x.Enabled })
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	y := store.YaraSchedule{Enabled: enabled}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&y); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(y.Name) == "" {
		http.Error(w, "a name is required", http.StatusBadRequest)
		return
	}
	if len(y.Paths) == 0 {
		http.Error(w, errNoScanPaths.Error(), http.StatusBadRequest)
		return
	}
	if err := s.checkYaraSchedule(r.Context(), &y); err != nil {
		writeHTTPError(w, err)
		return
	}
	y.CreatedBy = auth.CurrentUser(r.Context()).Username
	var out *store.YaraSchedule
	y.ID = r.PathValue("id")
	if y.ID != "" && y.Kind == "once" {
		old, err := s.store.GetYaraSchedule(r.Context(), y.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if y.NextRunAt, err = onceNextRun(old != nil && onceSpent(old.Kind, old.RunAt, old.LastRunAt), old != nil && !old.Enabled, y.Enabled, y.RunAt); err != nil {
			writeHTTPError(w, err)
			return
		}
	}
	if y.ID == "" {
		y.ID = idgen.New("ysch-")
		out, err = s.store.CreateYaraSchedule(r.Context(), y)
	} else {
		out, err = s.store.UpdateYaraSchedule(r.Context(), y)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if out == nil {
		http.Error(w, "no such schedule", http.StatusNotFound)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "hunt.yara.schedule_save", Actor: y.CreatedBy, Target: out.Name, Severity: "notice",
		Detail: map[string]any{"id": out.ID, "kind": out.Kind, "timezone": out.Timezone, "next": out.NextRunAt, "enabled": out.Enabled, "paths": out.Paths,
			"rule_ids": out.RuleIDs, "all_endpoints": out.AllEndpoints, "agent_ids": out.AgentIDs, "group_ids": out.GroupIDs}})
	writeJSONResponse(w, out)
}

func (s *Server) handleDeleteYaraSchedule(w http.ResponseWriter, r *http.Request) {
	cur, err := s.store.GetYaraSchedule(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if cur == nil {
		http.Error(w, "no such schedule", http.StatusNotFound)
		return
	}
	if _, err := s.store.DeleteYaraSchedule(r.Context(), cur.ID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "hunt.yara.schedule_delete", Actor: auth.CurrentUser(r.Context()).Username,
		Target: cur.Name, Severity: "notice", Detail: map[string]any{"id": cur.ID}})
	w.WriteHeader(http.StatusNoContent)
}

// resolveYaraScheduleSave checks a save against everything the schedule
// would reach now.
func resolveYaraScheduleSave(s *Server, _ *http.Request, body []byte) (endpointAction, error) {
	var y store.YaraSchedule
	if err := json.Unmarshal(body, &y); err != nil {
		return endpointAction{}, httpError{http.StatusBadRequest, "invalid JSON body"}
	}
	return endpointAction{Summary: "save scheduled YARA scan", Fleet: func(ctx context.Context) ([]string, error) {
		return s.yaraScheduleTargets(ctx, y)
	}}, nil
}

// yaraScheduleTargets resolves a schedule's own targeting, before anybody's
// rights narrow it. Only all_endpoints means the fleet.
func (s *Server) yaraScheduleTargets(ctx context.Context, y store.YaraSchedule) ([]string, error) {
	if y.AllEndpoints {
		return s.allAgentIDs(ctx)
	}
	ids := append([]string{}, y.AgentIDs...)
	if len(y.GroupIDs) > 0 {
		members, err := s.groupMembers(ctx, y.GroupIDs)
		if err != nil {
			return nil, err
		}
		ids = append(ids, members...)
	}
	return cleanIDs(ids), nil
}

// closeLostYaraScans marks scans that will never report as failed: an agent
// keeps its queue in memory, so a restart there loses them silently.
func (s *Server) closeLostYaraScans(ctx context.Context, now time.Time) {
	if n, err := s.store.FailLostYaraScans(ctx, now.Add(-yaraScanLost)); err != nil {
		s.logger.Warn("closing lost yara scans failed", "error", err)
	} else if n > 0 {
		s.logger.Info("yara scans never reported and were marked failed", "scans", n)
	}
}

// yaraScheduleLoop fires due schedules once a minute, as the other
// schedulers do, and closes scans that were lost.
func (s *Server) yaraScheduleLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runDueYaraSchedules(ctx, time.Now().UTC())
			s.closeLostYaraScans(ctx, time.Now())
		}
	}
}

func (s *Server) runDueYaraSchedules(ctx context.Context, now time.Time) {
	due, err := s.store.DueYaraSchedules(ctx, now)
	if err != nil {
		s.logger.Warn("could not load due yara schedules", "error", err)
		return
	}
	for _, d := range due {
		// Read again: the ones before this can take minutes, and it may
		// have been edited, paused or deleted meanwhile.
		y, err := s.store.GetYaraSchedule(ctx, d.ID)
		if err != nil {
			s.logger.Warn("read due yara schedule failed", "id", d.ID, "error", err)
			continue
		}
		if y == nil || !y.Enabled || y.NextRunAt == nil || y.NextRunAt.After(now) {
			continue
		}
		var next *time.Time
		if y.Kind != "once" {
			if next, err = maintenance.NextRun(y.Kind, y.TimeOfDay, y.Weekday, y.Timezone, now); err != nil {
				s.logger.Warn("yara schedule has a bad cadence", "schedule", y.Name, "error", err)
			}
		}
		// Booked before anything is sent, so a server that dies midway
		// does not fire it again every minute.
		booked, err := s.store.BookYaraSchedule(ctx, y.ID, y.NextRunAt, now, next)
		if err != nil {
			s.logger.Warn("could not advance yara schedule", "id", y.ID, "error", err)
			continue
		}
		if !booked {
			continue
		}
		result, err := s.fireYaraSchedule(ctx, *y, now)
		if err != nil {
			result = "Not run: " + err.Error()
			s.logger.Warn("scheduled yara scan did not run", "schedule", y.Name, "error", err)
			s.audit(ctx, auditEvent{Action: "hunt.yara.schedule_skipped", Actor: "system", Target: y.Name, Severity: "warning",
				Detail: map[string]any{"id": y.ID, "author": y.CreatedBy, "reason": err.Error()}})
			s.notify(ctx, "warning", "Schedule", "Scheduled YARA scan could not run", y.Name+": "+err.Error(), "/hunt#rules")
		}
		if err := s.store.SetYaraScheduleResult(ctx, y.ID, result); err != nil {
			s.logger.Warn("record yara schedule result", "schedule", y.Name, "error", err)
		}
	}
}

// fireYaraSchedule runs one occurrence as the schedule's author, with the
// permission and management rights they hold now. An error means nothing
// was sent.
func (s *Server) fireYaraSchedule(ctx context.Context, y store.YaraSchedule, now time.Time) (string, error) {
	pctx, ok, err := s.endpointActionAuthor(ctx, y.CreatedBy)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", scheduleError("its author no longer exists or is inactive; save it again under an active account")
	}
	if can, err := s.auth.HasPermission(pctx, auth.CurrentUser(pctx), auth.PermSettingsManage); err != nil {
		return "", err
	} else if !can {
		return "", scheduleError("its author no longer has the " + auth.PermSettingsManage + " permission")
	}
	specs, err := s.scheduledYaraSpecs(ctx, y)
	if err != nil {
		return "", err
	}
	ids, err := s.yaraScheduleTargets(ctx, y)
	if err != nil {
		return "", err
	}
	ids, _, err = s.narrowTargets(pctx, "", ids)
	if err != nil {
		return "", err
	}
	running, err := s.store.OpenYaraScheduleScans(ctx, y.ID, now.Add(-yaraScanLost))
	if err != nil {
		return "", err
	}
	online := s.onlineOnly(ctx, ids)
	offline, busy, closed := len(ids)-len(online), 0, 0
	targets := online[:0:0]
	for _, id := range online {
		switch {
		case running[id]:
			busy++
		case !s.windowCheck(ctx, id, "deploy", now).Allowed:
			closed++
		default:
			targets = append(targets, id)
		}
	}
	names := make([]string, 0, len(specs))
	for _, sp := range specs {
		names = append(names, sp.Name)
	}
	skipped := ""
	for _, c := range []struct {
		n    int
		what string
	}{{offline, "offline"}, {busy, "still running the last scan"}, {closed, "outside a maintenance window"}} {
		if c.n > 0 {
			skipped += fmt.Sprintf(" · %d %s", c.n, c.what)
		}
	}
	if len(targets) == 0 {
		return "No endpoint to scan" + skipped, nil
	}
	s.audit(ctx, auditEvent{Action: "hunt.yara.scan", Actor: "schedule: " + y.Name, Target: fmt.Sprintf("%d endpoint(s)", len(targets)),
		Severity: "notice", Detail: map[string]any{"schedule_id": y.ID, "author": y.CreatedBy, "agent_ids": targets, "paths": y.Paths,
			"rules": names, "offline": offline, "still_running": busy, "outside_window": closed}})
	budget := y.TimeBudgetSeconds
	if budget <= 0 {
		budget = yaraManualBudget
	}
	res := s.fanOutYaraScan(ctx, targets, "schedule: "+y.Name, y.ID, proto.YaraScanJob{Rules: specs, Paths: y.Paths,
		Exclude: y.Exclude, MaxFileBytes: y.MaxFileBytes, TimeBudgetSeconds: budget, Origin: "schedule"})
	out := fmt.Sprintf("%d scan(s) started", res.Dispatched)
	if res.Failed > 0 {
		out += fmt.Sprintf(" · %d refused or did not answer", res.Failed)
	}
	partial := 0
	for _, sc := range res.Scans {
		if sc.LeftOut != "" {
			partial++
		}
	}
	if partial > 0 {
		out += fmt.Sprintf(" · %d without the rules or paths that need a newer agent", partial)
	}
	return out + skipped, nil
}

// scheduledYaraSpecs is the schedule's rules that are enabled now. A person
// may scan with a disabled rule by naming it; an unattended scan does not,
// since disabling a rule is how somebody stops it.
func (s *Server) scheduledYaraSpecs(ctx context.Context, y store.YaraSchedule) ([]proto.YaraRuleSpec, error) {
	specs, err := s.yaraSpecs(ctx, nil, false)
	if err != nil {
		return nil, err
	}
	if len(y.RuleIDs) > 0 {
		want := idSet(y.RuleIDs)
		kept := specs[:0:0]
		for _, sp := range specs {
			if want[sp.ID] {
				kept = append(kept, sp)
			}
		}
		specs = kept
	}
	if len(specs) == 0 {
		return nil, scheduleError("none of its YARA rules exists and is enabled")
	}
	return specs, nil
}
