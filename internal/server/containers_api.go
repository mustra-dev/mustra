package server

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Containers: the containers sensor across the fleet, what needs attention
// first. It only reports. mustra does not pull images or recreate containers:
// an unattended image update is how a working service breaks overnight, so
// the decision stays with whoever reads this.

// containerRow is a container and the endpoint it runs on.
type containerRow struct {
	proto.ContainerInfo
	AgentID     string `json:"agent_id"`
	Hostname    string `json:"hostname"`
	Online      bool   `json:"online"`
	CollectedAt string `json:"collected_at"`
	// ReleasesURL is the image's project's release notes on GitHub, when
	// its source label names a GitHub repository.
	ReleasesURL string `json:"releases_url,omitempty"`
}

// containersResponse is what GET /api/containers answers. Counts and Hosts
// cover the rows answered, so a filtered request counts only its filter.
type containersResponse struct {
	Containers []containerRow `json:"containers"`
	Counts     map[string]int `json:"counts"`
	Hosts      int            `json:"hosts"`
	// Reporting is how many of the endpoints asked about have reported
	// their containers at all, one with none included. Zero for an
	// endpoint: it has no engine the agent can read, or its agent predates
	// the sensor.
	Reporting int `json:"reporting"`
}

var containerUpdateRank = map[string]int{
	proto.ContainerUpdateAvailable: 0,
	proto.ContainerCheckFailed:     1,
	proto.ContainerNotChecked:      2,
	proto.ContainerUpToDate:        3,
}

func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request) {
	filter := containerFilter{AgentID: r.URL.Query().Get("agent_id"), Update: r.URL.Query().Get("update")}
	if !filter.valid() {
		http.Error(w, "unknown update status", http.StatusBadRequest)
		return
	}
	// Asking about one endpoint is viewing the sensor on its page, which a
	// content set that lists sensors can withhold.
	if filter.AgentID != "" && !s.requireSensor(w, r, string(proto.SensorContainers)) {
		return
	}
	resp, err := s.listContainers(r.Context(), filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, resp)
}

// containerFilter narrows the fleet's containers; empty fields match all.
type containerFilter struct {
	AgentID  string
	Hostname string // any case
	Update   string
	Name     string // the container's name, exactly
}

func (f containerFilter) valid() bool {
	_, known := containerUpdateRank[f.Update]
	return f.Update == "" || known
}

func (s *Server) listContainers(ctx context.Context, filter containerFilter) (containersResponse, error) {
	resp := containersResponse{Containers: []containerRow{}, Counts: map[string]int{}}
	var rows []store.AgentSensorRow
	var err error
	if filter.AgentID == "" {
		rows, err = s.store.ListSensorDataForSensor(ctx, string(proto.SensorContainers))
	} else if rec, one := s.store.GetSensorData(ctx, filter.AgentID, string(proto.SensorContainers)); one != nil {
		err = one
	} else if rec != nil {
		rows = []store.AgentSensorRow{{AgentID: rec.AgentID, CollectedAt: rec.CollectedAt, Data: rec.Data}}
	}
	if err != nil {
		return resp, err
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return resp, err
	}
	hostnames, online := map[string]string{}, map[string]bool{}
	for _, a := range agents {
		hostnames[a.AgentID], online[a.AgentID] = a.Hostname, a.Online
	}
	hosts := map[string]bool{}
	for _, row := range rows {
		hostname, enrolled := hostnames[row.AgentID]
		if !enrolled || (filter.AgentID != "" && row.AgentID != filter.AgentID) ||
			(filter.Hostname != "" && !strings.EqualFold(hostname, filter.Hostname)) {
			continue
		}
		var list []proto.ContainerInfo
		if err := json.Unmarshal(row.Data, &list); err != nil {
			s.logger.Warn("container snapshot not usable", "agent_id", row.AgentID, "error", err)
			continue
		}
		resp.Reporting++
		for _, c := range list {
			s.concludeFromRegistry(&c)
			// Nothing but a verified answer may read as a conclusion.
			if _, known := containerUpdateRank[c.Update]; !known {
				c.Update = proto.ContainerNotChecked
			}
			if (filter.Update != "" && c.Update != filter.Update) || (filter.Name != "" && c.Name != filter.Name) {
				continue
			}
			resp.Counts[c.Update]++
			hosts[row.AgentID] = true
			resp.Containers = append(resp.Containers, containerRow{
				ContainerInfo: c, AgentID: row.AgentID, Hostname: hostname, Online: online[row.AgentID],
				CollectedAt: row.CollectedAt.UTC().Format(time.RFC3339), ReleasesURL: releasesURL(c),
			})
		}
	}
	resp.Hosts = len(hosts)
	slices.SortStableFunc(resp.Containers, func(a, b containerRow) int {
		return cmp.Or(
			cmp.Compare(containerUpdateRank[a.Update], containerUpdateRank[b.Update]),
			cmp.Compare(a.Hostname, b.Hostname),
			cmp.Compare(a.Name, b.Name),
		)
	})
	return resp, nil
}
