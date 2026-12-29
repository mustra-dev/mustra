package server

// Waking a schedule's offline targets before it runs: shared by patch
// schedules, software schedules and playbooks.
//
// At its due time a firing wakes the offline endpoints it would reach and
// stays due for the chosen minutes, then goes ahead with whatever is online.
// The wait is a column on the schedule, so it survives a server restart.

import (
	"context"
	"net/http"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// requireWakeFirst checks a schedule's wake_minutes against its bounds and
// the caller's right to wake endpoints, answering the refusal itself.
func (s *Server) requireWakeFirst(w http.ResponseWriter, r *http.Request, minutes int) bool {
	if minutes < 0 || minutes > int(wakeMaxWait/time.Minute) {
		http.Error(w, "wake_minutes is 0 (off) to 60", http.StatusBadRequest)
		return false
	}
	if minutes == 0 {
		return true
	}
	if may, err := s.auth.HasPermission(r.Context(), auth.CurrentUser(r.Context()), auth.PermEndpointsWake); err != nil || !may {
		http.Error(w, "waking targets first needs the endpoints.wake permission", http.StatusForbidden)
		return false
	}
	return true
}

// wakeFirst is one due firing that may wake its targets before it runs.
type wakeFirst struct {
	What   string // for the log: "patch schedule"
	Name   string
	Source string // recorded on the wake run
	// Author is who the firing acts as; Module is the action group that
	// bounds it, "" for management rights alone.
	Author, Module   string
	Minutes          int
	DueAt, StartedAt *time.Time
	// Targets is every endpoint the firing would reach were all of them
	// online. Its context carries the author.
	Targets func(author context.Context) ([]string, error)
	// Started records that the wait began, or reports false when the
	// schedule was changed while the packets went out.
	Started func(at time.Time) (bool, error)
}

// wakeBeforeFiring wakes the firing's offline targets and reports whether the
// firing should be held for now. Once the wait is over, or when nothing could
// be woken, it goes ahead and reaches whatever is online then. The wake acts
// as the schedule's author, within their management rights and only if they
// may still wake endpoints.
func (s *Server) wakeBeforeFiring(ctx context.Context, f wakeFirst) bool {
	if f.Minutes <= 0 {
		return false
	}
	// A mark older than the due time belongs to an earlier firing.
	if f.StartedAt != nil && (f.DueAt == nil || !f.StartedAt.Before(*f.DueAt)) {
		return time.Since(*f.StartedAt) < time.Duration(f.Minutes)*time.Minute
	}
	log := s.logger.With("schedule", f.Name, "kind", f.What)
	pctx, ok := s.endpointActionPrincipal(ctx, f.Author)
	if !ok {
		return false // the firing itself says why it does not run
	}
	if s.auth != nil {
		if may, err := s.auth.HasPermission(pctx, auth.CurrentUser(pctx), auth.PermEndpointsWake); err != nil || !may {
			log.Info("not waking targets: the author may no longer wake endpoints")
			return false
		}
	}
	targets, err := f.Targets(pctx)
	if err != nil {
		log.Warn("resolve wake targets failed", "error", err)
		return false
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		log.Warn("resolve wake targets failed", "error", err)
		return false
	}
	asleep := map[string]bool{}
	for _, a := range agents {
		asleep[a.AgentID] = a.Managed && !a.Online
	}
	var offline []string
	for _, id := range targets {
		if asleep[id] {
			offline = append(offline, id)
		}
	}
	if len(offline) == 0 {
		return false
	}
	kept, _, err := s.narrowTargets(pctx, f.Module, offline)
	if err != nil || len(kept) == 0 {
		return false
	}
	if len(kept) > wakeMaxTargets {
		kept = kept[:wakeMaxTargets]
	}
	run, woken, err := s.wake(pctx, f.Author, f.Source, kept, wakeRequest{RelaysPerTarget: wakeDefaultRelays, WaitMinutes: f.Minutes})
	if err != nil {
		log.Warn("wake failed; going ahead with what is online", "error", err)
		return false
	}
	sent, notReady := 0, 0
	for _, t := range woken {
		if t.WakeReady == proto.WakeNotArmed {
			notReady++
		}
		if t.Status == store.WakeSent || t.Status == store.WakeWoke {
			sent++
		}
	}
	if sent == 0 {
		// Nothing could be woken (the run says why): waiting would only
		// delay what is online.
		log.Info("no offline target could be woken; going ahead with what is online", "wake_run", run.ID)
		return false
	}
	current, err := f.Started(time.Now().UTC())
	if err != nil {
		log.Warn("mark schedule waking failed; going ahead with what is online", "error", err)
		return false
	}
	if !current {
		// Edited while the packets went out: what was read is out of date,
		// so leave it to the next look at the schedule.
		return true
	}
	log.Info("woke offline targets first", "targets", len(kept), "sent", sent, "wake_run", run.ID, "wait_minutes", f.Minutes, "not_set_to_wake", notReady)
	return true
}
