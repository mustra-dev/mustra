package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// How long finished records are kept. Replacement jobs and installs are
// evidence of who did what to which machine, so they outlast a year's audit;
// a device a survey keeps missing is only clutter after a month. A patch's
// first sighting decides when a policy may install it, so it is kept long
// after the last endpoint reported it: one switched off for a season still
// counts from the original date.
const (
	deviceReplacementKeep    = 400 * 24 * time.Hour
	provisioningInstallKeep  = 400 * 24 * time.Hour
	networkSurveyDevicesKeep = 30 * 24 * time.Hour
	notificationsKeep        = 90 * 24 * time.Hour
	patchObservationsKeep    = 400 * 24 * time.Hour
)

// The run history's limit can be set, and a year and a month is what it is
// until somebody does. The audit log is never shortened until somebody asks:
// many have to keep it longer than mustra could guess.
const (
	defaultHistoryRetentionDays = 400
	defaultAuditRetentionDays   = 0
	minRecordRetentionDays      = 90
	maxRecordRetentionDays      = 3650
)

// checkRecordRetention refuses a limit short enough to delete what somebody
// is still working with. 0 keeps everything.
func checkRecordRetention(field string, days *int) error {
	if days == nil || *days == 0 || (*days >= minRecordRetentionDays && *days <= maxRecordRetentionDays) {
		return nil
	}
	return fmt.Errorf("%s must be 0 (keep for ever) or between %d and %d", field, minRecordRetentionDays, maxRecordRetentionDays)
}

// retentionDays reads one limit from the stored settings. An unreadable value
// is an error and not the default, which could delete what was to be kept.
func retentionDays(settings map[string]string, key string, def int) (int, error) {
	v := settings[key]
	if v == "" {
		return def, nil
	}
	days, err := strconv.Atoi(v)
	if err == nil {
		err = checkRecordRetention(key, &days)
	}
	if err != nil {
		return 0, err
	}
	return days, nil
}

// updateRecordRetention saves the limits and reports whether to go on. What
// is past a new limit goes at the next hourly clean-up, not at once, so a slip
// can still be taken back.
func (s *Server) updateRecordRetention(w http.ResponseWriter, r *http.Request, req updateSettingsRequest, who string) bool {
	ctx := r.Context()
	stored, err := s.store.GetAllSettings(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	for _, f := range []struct {
		days        *int
		key, action string
		target      string
		def         int
	}{
		{req.HistoryRetentionDays, settingHistoryRetentionDays, "settings.history_retention", "run history", defaultHistoryRetentionDays},
		{req.AuditRetentionDays, settingAuditRetentionDays, "settings.audit_retention", "audit log", defaultAuditRetentionDays},
	} {
		if f.days == nil {
			continue
		}
		was, err := retentionDays(stored, f.key, f.def)
		if err == nil && was == *f.days {
			continue
		}
		if !s.auditIdentity(w, r, f.action, f.target, map[string]any{"days": *f.days, "was": was}) {
			return false
		}
		if err := s.store.SetSetting(ctx, f.key, strconv.Itoa(*f.days), who); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return false
		}
	}
	return true
}

// changesAuditRetention is whether the request asks for another limit on the
// audit log than the one in use; a form may send back what it was given.
func (s *Server) changesAuditRetention(ctx context.Context, days *int) (bool, error) {
	if days == nil {
		return false, nil
	}
	settings, err := s.store.GetAllSettings(ctx)
	if err != nil {
		return false, err
	}
	was, err := retentionDays(settings, settingAuditRetentionDays, defaultAuditRetentionDays)
	return err != nil || was != *days, nil
}

// recordPruneLoop applies those limits every hour.
func (s *Server) recordPruneLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pruneRecords(ctx, time.Now())
		}
	}
}

func (s *Server) pruneRecords(ctx context.Context, now time.Time) {
	for _, p := range []struct {
		what  string
		prune func(context.Context, time.Time) (int64, error)
		keep  time.Duration
	}{
		{"device replacement jobs", s.store.PruneDeviceReplacements, deviceReplacementKeep},
		{"provisioning installs", s.store.PruneProvisioningInstalls, provisioningInstallKeep},
		{"network survey devices", s.store.PruneNetworkSurveyDevices, networkSurveyDevicesKeep},
		{"notifications", s.store.PruneNotifications, notificationsKeep},
		{"patch sightings", s.store.PurgePatchObservations, patchObservationsKeep},
	} {
		if n, err := p.prune(ctx, now.Add(-p.keep)); err != nil {
			s.logger.Warn("pruning old records failed", "what", p.what, "error", err)
		} else if n > 0 {
			s.logger.Info("pruned old records", "what", p.what, "count", n)
		}
	}
	s.pruneHistory(ctx, now)
	if n, err := s.store.PruneMCPOAuth(ctx, now); err != nil {
		s.logger.Warn("pruning old records failed", "what", "connected AI clients", "error", err)
	} else if n > 0 {
		s.logger.Info("pruned old records", "what", "connected AI clients", "count", n)
	}
	if n, err := s.pruneAIConversations(ctx, now); err != nil {
		s.logger.Warn("pruning old records failed", "what", "assistant conversations", "error", err)
	} else if n > 0 {
		s.logger.Info("pruned old records", "what", "assistant conversations", "count", n)
	}
}

// pruneHistory applies the two limits that can be set.
func (s *Server) pruneHistory(ctx context.Context, now time.Time) {
	settings, err := s.store.GetAllSettings(ctx)
	if err != nil {
		s.logger.Warn("pruning old records failed", "what", "run history", "error", err)
		return
	}
	days, err := retentionDays(settings, settingHistoryRetentionDays, defaultHistoryRetentionDays)
	if err != nil {
		s.logger.Warn("pruning old records failed", "what", "run history", "error", err)
	} else if days > 0 {
		before := now.AddDate(0, 0, -days)
		for _, p := range []struct {
			what  string
			prune func(context.Context, time.Time) (int64, error)
		}{
			{"questions", s.store.PruneQuestionHistory},
			// Before the deployments: a run that is a playbook's step stays
			// as long as the playbook's own.
			{"playbook runs", s.store.PrunePlaybookRuns},
			{"deployment runs", s.store.PruneDeploymentRuns},
			{"MDM commands", s.store.PruneMDMCommands},
			{"network survey runs", s.store.PruneNetworkSurveyRuns},
			{"approval requests", s.store.PruneApprovalRequests},
			{"endpoint access requests", s.store.PruneJumpGrants},
		} {
			if n, err := p.prune(ctx, before); err != nil {
				s.logger.Warn("pruning old records failed", "what", p.what, "error", err)
			} else if n > 0 {
				s.logger.Info("pruned old records", "what", p.what, "count", n)
			}
		}
	}
	days, err = retentionDays(settings, settingAuditRetentionDays, defaultAuditRetentionDays)
	if err != nil {
		s.logger.Warn("pruning old records failed", "what", "audit log", "error", err)
		return
	}
	if days == 0 {
		return
	}
	before := now.AddDate(0, 0, -days)
	n, err := s.store.PruneAuditEvents(ctx, before)
	if err != nil {
		s.logger.Warn("pruning old records failed", "what", "audit log", "error", err)
	} else if n > 0 {
		s.audit(ctx, auditEvent{Action: "audit.pruned", Actor: "system", Target: "audit log", Severity: "notice",
			Detail: map[string]any{"deleted": n, "before": before.UTC().Format(time.RFC3339), "kept_days": days}})
		s.logger.Info("pruned old records", "what", "audit log", "count", n)
	}
}
