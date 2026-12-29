package server

// Apple's list of the macOS versions it offers (internal/mdm/os_versions.go):
// fetched once a day while Apple MDM is on and kept in settings, so that a
// restart neither loses it nor fetches it again.

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	mdmVersionsSetting = "mdm.os_versions"
	// mdmVersionsEvery is Apple's limit: no more than once a day.
	mdmVersionsEvery = 24 * time.Hour
	// mdmVersionsKeep is how long a list is gone by when no newer one can be
	// fetched. Apple adds and drops versions every few weeks.
	mdmVersionsKeep = 7 * 24 * time.Hour
)

// mdmVersionList is the list as kept.
type mdmVersionList struct {
	TriedAt   time.Time      `json:"tried_at"`
	FetchedAt *time.Time     `json:"fetched_at,omitempty"`
	Error     string         `json:"error,omitempty"`
	Versions  mdm.OSVersions `json:"versions,omitempty"`
}

// mdmVersions is the list to check against: without versions when there is
// none recent enough.
func (s *Server) mdmVersions(ctx context.Context) mdmVersionList {
	l := s.mdmLoadVersions(ctx)
	if l.FetchedAt == nil || time.Since(*l.FetchedAt) > mdmVersionsKeep {
		l.Versions, l.FetchedAt = nil, nil
	}
	return l
}

func (s *Server) mdmLoadVersions(ctx context.Context) (l mdmVersionList) {
	raw, err := s.store.GetSetting(ctx, mdmVersionsSetting)
	if err != nil {
		s.logger.Warn("apple mdm: reading the list of macOS versions failed", "error", err)
	} else if raw != "" {
		_ = json.Unmarshal([]byte(raw), &l)
	}
	return l
}

// mdmRefreshVersions fetches the list when a day has passed since the last
// try, whether or not that one worked.
func (s *Server) mdmRefreshVersions(ctx context.Context) {
	l, now := s.mdmLoadVersions(ctx), time.Now().UTC()
	if since := now.Sub(l.TriedAt); since >= 0 && since < mdmVersionsEvery {
		return
	}
	save := func() error {
		b, err := json.Marshal(l)
		if err != nil {
			return err
		}
		return s.store.SetSetting(ctx, mdmVersionsSetting, string(b), "system")
	}
	// The try is recorded first: a server that keeps restarting must not ask
	// Apple each time.
	l.TriedAt = now
	if err := save(); err != nil {
		s.logger.Warn("apple mdm: recording the fetch of macOS versions failed, so it was left out", "error", err)
		return
	}
	versions, err := s.mdmFetchVersions(ctx)
	if err != nil {
		s.logger.Warn("apple mdm: fetching the macOS versions Apple offers failed", "error", err)
		l.Error = err.Error()
	} else {
		l.Error, l.FetchedAt, l.Versions = "", &now, versions
	}
	if err := save(); err != nil {
		s.logger.Warn("apple mdm: keeping the list of macOS versions failed", "error", err)
	}
}

func (s *Server) mdmFetchVersions(ctx context.Context) (mdm.OSVersions, error) {
	url, client := s.mdmRT.versionsURL, s.mdmRT.versionsClient
	if url == "" {
		url = mdm.OSVersionsURL
	}
	if client == nil {
		var err error
		if client, err = mdm.VersionsClient(); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return mdm.FetchOSVersions(req, client)
}

// mdmModelID is how Apple's list names a Mac's model, "" when the Mac has
// not said. Up to macOS 26 it is in the device information, from 15 on in
// the status reports.
func mdmModelID(st mdm.DeclarativeStatus, deviceInfo json.RawMessage) string {
	if st.DeviceID != "" {
		return st.DeviceID
	}
	var info struct{ SoftwareUpdateDeviceID string }
	_ = json.Unmarshal(deviceInfo, &info)
	return info.SoftwareUpdateDeviceID
}

func (l mdmVersionList) check(u mdm.DeclaredUpdate, dev *store.MDMDevice) string {
	return l.Versions.Check(u.Version, u.Build, mdmModelID(dev.DDMStatus, dev.DeviceInfo), time.Now())
}
