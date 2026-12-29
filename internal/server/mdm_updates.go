package server

// macOS software updates through MDM commands: what a Mac offers, sending
// one, and following it until the Mac reports the new version. Which macOS
// versions take the commands is internal/mdm/updates.go.

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	// mdmUpdateFollow is how long an update is followed. One the person may
	// put off can take days; past this the page still answers when asked.
	mdmUpdateFollow = 7 * 24 * time.Hour
	// mdmUpdateAsk spaces the questions, which fill the command history.
	mdmUpdateAsk = 4 * time.Hour
)

// mdmUpdateRequest is a macOS update somebody asked for and how it stands.
type mdmUpdateRequest struct {
	CommandUUID   string    `json:"command_uuid"`
	ProductKey    string    `json:"product_key"`
	Name          string    `json:"name"`
	Version       string    `json:"version"`
	InstallAction string    `json:"install_action"`
	RequestedBy   string    `json:"requested_by"`
	RequestedAt   time.Time `json:"requested_at"`
	mdm.UpdateProgress
}

// mdmUpdatesView is what is known about a Mac's software updates.
type mdmUpdatesView struct {
	// Supported says whether the Mac's macOS takes update commands;
	// Unsupported is the reason when it does not.
	Supported   bool   `json:"supported"`
	Unsupported string `json:"unsupported,omitempty"`
	// Available is the Mac's last answer to AvailableOSUpdates.
	Available   []mdm.AvailableUpdate `json:"available"`
	AvailableAt *time.Time            `json:"available_at,omitempty"`
	// Requested holds the newest request for each update, newest first. Its
	// state is waiting, cancelled, failed, accepted, downloading,
	// downloaded, installing, installed, or gone (the Mac no longer offers
	// it: installed, or replaced by a newer one).
	Requested []mdmUpdateRequest `json:"requested"`
}

func (s *Server) mdmUpdatesView(ctx context.Context, dev *store.MDMDevice) (mdmUpdatesView, error) {
	v := mdmUpdatesView{Supported: true, Available: mdm.ParseAvailableUpdates(dev.OSUpdates), AvailableAt: dev.OSUpdatesAt, Requested: []mdmUpdateRequest{}}
	if err := mdm.UpdatesSupported(dev.OSVersion); err != nil {
		v.Supported, v.Unsupported = false, err.Error()
	}
	cmds, err := s.store.ListMDMUpdateCommands(ctx, dev.UDID)
	if err != nil {
		return v, err
	}
	reports := mdm.UpdateReports{OSVersion: dev.OSVersion, DeviceInfoAt: dev.DeviceInfoAt, Available: dev.OSUpdates, AvailableAt: dev.OSUpdatesAt,
		Status: dev.OSUpdateStatus, StatusAt: dev.OSUpdateStatusAt}
	seen := map[string]bool{}
	for _, c := range cmds {
		p := mdmUpdateParams(c)
		if seen[p.ProductKey] {
			continue
		}
		seen[p.ProductKey] = true
		v.Requested = append(v.Requested, mdmUpdateRequest{CommandUUID: c.UUID, ProductKey: p.ProductKey, Name: p.UpdateName, Version: p.UpdateVersion,
			InstallAction: p.InstallAction, RequestedBy: c.RequestedBy, RequestedAt: c.CreatedAt,
			UpdateProgress: mdm.ProgressOf(mdm.UpdateAttempt{Params: c.Params, State: c.State, SentAt: c.SentAt, Result: c.Result, ErrorChain: c.ErrorChain}, reports)})
	}
	return v, nil
}

// mdmCheckUpdate checks an update command against the Mac it is for, and
// fills in what the Mac calls the update. Only an update the Mac listed can
// be sent, so nobody approves a product key they cannot read.
func mdmCheckUpdate(dev *store.MDMDevice, requestType string, p *mdm.CommandParams) error {
	if err := mdm.UpdatesSupported(dev.OSVersion); err != nil {
		return httpError{http.StatusConflict, err.Error()}
	}
	if requestType != mdm.CmdScheduleOSUpdate {
		return nil
	}
	for _, u := range mdm.ParseAvailableUpdates(dev.OSUpdates) {
		if u.ProductKey != p.ProductKey {
			continue
		}
		if err := p.CheckUpdate(u, dev.OSVersion); err != nil {
			return httpError{http.StatusBadRequest, err.Error()}
		}
		p.UpdateName, p.UpdateVersion, p.UpdateIsOS = u.Name, u.Version, u.MacOS
		return nil
	}
	return httpError{http.StatusConflict, "this Mac has not listed that update; ask it for its available updates first"}
}

// mdmFollowUpdates asks Macs that accepted an update how it stands. The
// last question, for the macOS version, is what tells that it is installed.
func (s *Server) mdmFollowUpdates(ctx context.Context) {
	now := time.Now()
	udids, err := s.store.MDMDevicesUpdating(ctx, now.Add(-mdmUpdateFollow), now.Add(-mdmUpdateAsk))
	if err != nil {
		s.logger.Warn("apple mdm: looking for updates to follow failed", "error", err)
		return
	}
	for _, udid := range udids {
		dev, err := s.store.GetMDMDevice(ctx, udid)
		if err != nil || dev == nil {
			continue
		}
		v, err := s.mdmUpdatesView(ctx, dev)
		if err != nil {
			continue
		}
		open := false
		for _, u := range v.Requested {
			open = open || !mdm.UpdateSettled(u.State) && now.Sub(u.RequestedAt) < mdmUpdateFollow
		}
		if !open {
			continue
		}
		kinds := []string{mdm.CmdDeviceInformation}
		if v.Supported {
			kinds = []string{mdm.CmdOSUpdateStatus, mdm.CmdAvailableOSUpdates, mdm.CmdDeviceInformation}
		}
		for _, k := range kinds {
			if _, err := s.mdmEnqueue(ctx, dev, k, mdm.CommandParams{}, "", mdmDeviceActor, ""); err != nil {
				s.logger.Warn("apple mdm: asking for an update's progress failed", "udid", udid, "error", err)
			}
		}
		s.mdmPush(ctx, udid)
	}
}

func mdmUpdateParams(c store.MDMCommand) (p mdm.CommandParams) {
	_ = json.Unmarshal(c.Params, &p)
	return p
}
