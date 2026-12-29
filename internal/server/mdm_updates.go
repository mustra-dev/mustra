package server

// macOS software updates through MDM commands (updates with a deadline are
// mdm_declarative.go): what a Mac offers, sending
// one, and following it until the Mac reports the new version. Which macOS
// versions take the commands is internal/mdm/updates.go.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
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

// Ways to install macOS on a Mac (mdmUpdatesView.Offer), and the install
// action an update with a deadline is listed under.
const (
	mdmOfferDeadline  = "deadline"
	mdmOfferCommand   = "command"
	mdmActionDeadline = "Deadline"
)

// mdmUpdateRequest is a macOS update somebody asked for and how it stands.
type mdmUpdateRequest struct {
	// CommandUUID and ProductKey are set for one sent as a command,
	// DeclarationID and Deadline (the Mac's local time) for one set with a
	// deadline.
	CommandUUID   string    `json:"command_uuid,omitempty"`
	ProductKey    string    `json:"product_key,omitempty"`
	DeclarationID string    `json:"declaration_id,omitempty"`
	Deadline      string    `json:"deadline,omitempty"`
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
	// Requested holds the newest command for each update, and the updates
	// set with a deadline, newest first. The state is waiting, cancelled,
	// failed, accepted, downloading, downloaded, installing, installed, gone
	// (the Mac no longer offers it: installed, or replaced by a newer one),
	// and for a deadline also withdrawn or replaced.
	Requested []mdmUpdateRequest `json:"requested"`
	// Offer is how the console offers to install macOS itself on this Mac:
	// deadline, command, or empty when neither works.
	Offer string `json:"offer"`
	// Declarative is about update deadlines.
	Declarative mdmDeclarativeView `json:"declarative"`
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
	var declared []mdmUpdateRequest
	if v.Declarative, declared, err = s.mdmDeclarativeView(ctx, dev, v.Available); err != nil {
		return v, err
	}
	v.Requested = append(v.Requested, declared...)
	slices.SortStableFunc(v.Requested, func(a, b mdmUpdateRequest) int { return b.RequestedAt.Compare(a.RequestedAt) })
	// Where both work, the deadline: it is the one Apple keeps, and the
	// command stays for a Mac that refuses declarative management.
	switch state := v.Declarative.State; {
	case state != ddmUnsupported && (state != ddmFailed || !v.Supported):
		v.Offer = mdmOfferDeadline
	case v.Supported:
		v.Offer = mdmOfferCommand
	}
	return v, nil
}

// mdmCheckUpdate checks an update command against the Mac it is for, and
// fills in what the Mac calls the update. Only an update the Mac listed can
// be sent, so nobody approves a product key they cannot read.
func mdmCheckUpdate(dev *store.MDMDevice, requestType string, p *mdm.CommandParams) error {
	if requestType == mdm.CmdDeclarativeManagement {
		if err := mdmDeclarativeSupported(dev); err != nil {
			return httpError{http.StatusConflict, err.Error()}
		}
		return nil
	}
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
			// The Mac reports on a deadline by itself.
			open = open || u.CommandUUID != "" && !mdm.UpdateSettled(u.State) && now.Sub(u.RequestedAt) < mdmUpdateFollow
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
