package server

import (
	"context"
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
