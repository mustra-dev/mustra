package server

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Full Disk Access across the fleet: which Macs' agents macOS keeps out of
// part of the disk, from what each already reports about its own rights.

// The Full Disk Access states of a Mac.
const (
	fdaMissing     = "missing"
	fdaNotReported = "not_reported"
	fdaGranted     = "granted"
)

// fullDiskAccessMac is one Mac and what its agent last said.
type fullDiskAccessMac struct {
	AgentID         string `json:"agent_id"`
	Hostname        string `json:"hostname"`
	Site            string `json:"site"`
	Online          bool   `json:"online"`
	AgentVersion    string `json:"agent_version"`
	PlatformVersion string `json:"platform_version"`
	// State is missing, granted, or not_reported: the agent has sent
	// nothing about its rights, or nothing about Full Disk Access.
	State string `json:"state"`
	// MDMEnrolled decides how to grant it: macOS takes the profile only
	// from an MDM the Mac is enrolled in. Absent when State is
	// not_reported.
	MDMEnrolled *bool `json:"mdm_enrolled,omitempty"`
	// Remedy is the agent's own advice for this Mac, when it is missing.
	Remedy string `json:"remedy,omitempty"`
	// CollectedAt is when the agent last reported its rights, null if never.
	CollectedAt *time.Time `json:"collected_at"`
}

// fullDiskAccessResponse is what GET /api/clients/full-disk-access answers:
// every managed Mac, those missing it first.
type fullDiskAccessResponse struct {
	Macs        []fullDiskAccessMac `json:"macs"`
	Missing     int                 `json:"missing"`
	NotReported int                 `json:"not_reported"`
	Granted     int                 `json:"granted"`
}

// fullDiskAccessState reads a privileges snapshot. An agent leaves the field
// out when it is false, exactly as one that never measured it would, so
// "missing" is taken from the limitation the agent states beside it.
func fullDiskAccessState(data []byte) (state string, info proto.PrivilegeInfo) {
	// A list, or a bare object from agents that predate the list.
	var infos []proto.PrivilegeInfo
	if json.Unmarshal(data, &infos) == nil && len(infos) > 0 {
		info = infos[0]
	} else if json.Unmarshal(data, &info) != nil {
		return fdaNotReported, proto.PrivilegeInfo{}
	}
	if info.FullDiskAccess {
		return fdaGranted, info
	}
	if fullDiskAccessLimitation(info) >= 0 {
		return fdaMissing, info
	}
	return fdaNotReported, info
}

func fullDiskAccessLimitation(info proto.PrivilegeInfo) int {
	return slices.IndexFunc(info.Limitations, func(l string) bool { return strings.Contains(l, "Full Disk Access") })
}

func (s *Server) handleFullDiskAccess(w http.ResponseWriter, r *http.Request) {
	// The same sensor each endpoint's Privileges tab reads.
	if !s.requireSensor(w, r, string(proto.SensorPrivileges)) {
		return
	}
	agents, err := s.store.ListAgents(r.Context(), s.staleAfter())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, err := s.store.ListSensorDataForSensor(r.Context(), string(proto.SensorPrivileges))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	reported := map[string]int{}
	for i, row := range rows {
		reported[row.AgentID] = i
	}
	resp := fullDiskAccessResponse{Macs: []fullDiskAccessMac{}}
	for _, a := range agents {
		// A retired Mac is not there to be fixed.
		if a.OS != "darwin" || !a.Managed {
			continue
		}
		m := fullDiskAccessMac{AgentID: a.AgentID, Hostname: a.Hostname, Site: a.Site, Online: a.Online,
			AgentVersion: a.AgentVersion, PlatformVersion: a.PlatformVersion, State: fdaNotReported}
		if i, ok := reported[a.AgentID]; ok {
			at := rows[i].CollectedAt.UTC()
			m.CollectedAt = &at
			state, info := fullDiskAccessState(rows[i].Data)
			m.State = state
			if state != fdaNotReported {
				m.MDMEnrolled = &info.MDMEnrolled
			}
			if n := fullDiskAccessLimitation(info); state == fdaMissing && n < len(info.Remedy) {
				m.Remedy = info.Remedy[n]
			}
		}
		switch m.State {
		case fdaMissing:
			resp.Missing++
		case fdaGranted:
			resp.Granted++
		default:
			resp.NotReported++
		}
		resp.Macs = append(resp.Macs, m)
	}
	rank := map[string]int{fdaMissing: 0, fdaNotReported: 1, fdaGranted: 2}
	slices.SortStableFunc(resp.Macs, func(a, b fullDiskAccessMac) int {
		return cmp.Or(cmp.Compare(rank[a.State], rank[b.State]), cmp.Compare(a.Hostname, b.Hostname))
	})
	writeJSONResponse(w, resp)
}
