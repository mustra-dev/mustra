package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Application probes for patch health checks: which URL or port each
// endpoint checks before and after a patch job. The agent runs them
// (internal/agent/patch_probe.go) and validates them again.

const (
	// patchProbeAgentVersion is the first agent that runs them.
	patchProbeAgentVersion = "1.10.0"
	patchProbeMax          = 200
)

// patchProbeView is an entry of what GET /api/patches/probes answers.
type patchProbeView struct {
	store.PatchProbe
	// Endpoints is how many endpoints the probe covers now.
	Endpoints int `json:"endpoints"`
	// NotSupported is how many of them run an agent that does not know
	// probes; their patch jobs say "not checked".
	NotSupported int `json:"not_supported"`
	// GroupsDeleted is how many of its groups no longer exist.
	GroupsDeleted int `json:"groups_deleted"`
}

// listPatchProbesResponse is what GET /api/patches/probes answers.
type listPatchProbesResponse struct {
	Probes []patchProbeView `json:"probes"`
}

func (s *Server) handleListPatchProbes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	probes, err := s.store.ListPatchProbes(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	groups, err := s.store.ListComputerGroups(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]patchProbeView, 0, len(probes))
	for _, p := range probes {
		v := patchProbeView{PatchProbe: p}
		covered, err := s.patchProbeEndpoints(ctx, p)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, a := range agents {
			if covered[a.AgentID] {
				v.Endpoints++
				if versionIsNewer(patchProbeAgentVersion, a.AgentVersion) {
					v.NotSupported++
				}
			}
		}
		for _, id := range p.GroupIDs {
			if !slices.ContainsFunc(groups, func(g store.ComputerGroup) bool { return g.ID == id }) {
				v.GroupsDeleted++
			}
		}
		out = append(out, v)
	}
	writeJSONResponse(w, listPatchProbesResponse{Probes: out})
}

// patchProbeEndpoints is every endpoint a probe covers: those it names and
// its groups' members, and none when it has neither.
func (s *Server) patchProbeEndpoints(ctx context.Context, p store.PatchProbe) (map[string]bool, error) {
	set, err := s.agentsInGroups(ctx, p.GroupIDs)
	if err != nil {
		return nil, err
	}
	if set = maps.Clone(set); set == nil {
		set = map[string]bool{}
	}
	for _, id := range p.AgentIDs {
		set[id] = true
	}
	return set, nil
}

// patchProbesFor is the probes one endpoint's patch job is sent with.
func (s *Server) patchProbesFor(ctx context.Context, agentID string) ([]proto.PatchProbe, error) {
	probes, err := s.store.ListPatchProbes(ctx)
	if err != nil {
		return nil, err
	}
	var out []proto.PatchProbe
	for _, p := range probes {
		if !p.Enabled {
			continue
		}
		covered, err := s.patchProbeEndpoints(ctx, p)
		if err != nil {
			return nil, err
		}
		if covered[agentID] {
			out = append(out, protoPatchProbe(p))
		}
	}
	return out, nil
}

func protoPatchProbe(p store.PatchProbe) proto.PatchProbe {
	return proto.PatchProbe{ID: p.ID, Name: p.Name, Kind: p.Kind, Target: p.Target,
		ExpectStatus: p.ExpectStatus, ExpectText: p.ExpectText, AllowRemote: p.AllowRemote}
}

// savePatchProbeRequest is the body of POST /api/patches/probes and PUT
// /api/patches/probes/{id}. At least one group or endpoint is required.
type savePatchProbeRequest struct {
	Name string `json:"name" api:"required"`
	// Kind is http or tcp.
	Kind string `json:"kind" api:"required"`
	// Target is an http or https URL without credentials, or host:port for
	// tcp, as the endpoint itself reaches it: http://localhost:8080/health.
	Target string `json:"target" api:"required"`
	// ExpectStatus is the HTTP status that passes; 0 or omitted is any 2xx.
	ExpectStatus int `json:"expect_status,omitempty"`
	// ExpectText has to appear in the first 1 MiB of the HTTP response.
	ExpectText string `json:"expect_text,omitempty"`
	// AllowRemote lets the probe reach another machine. Without it the
	// agent connects only to its own endpoint's addresses.
	AllowRemote bool `json:"allow_remote,omitempty"`
	// Enabled left out turns a new probe on and leaves an existing one as
	// it is.
	Enabled  *bool    `json:"enabled,omitempty"`
	GroupIDs []string `json:"group_ids,omitempty"`
	AgentIDs []string `json:"agent_ids,omitempty"`
}

func (s *Server) handleSavePatchProbe(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req savePatchProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid probe", http.StatusBadRequest)
		return
	}
	if req.Name == "" || req.Kind == "" || req.Target == "" {
		http.Error(w, "name, kind and target are required", http.StatusBadRequest)
		return
	}
	u := auth.CurrentUser(ctx)
	p := store.PatchProbe{ID: idgen.New("probe-"), Name: strings.TrimSpace(req.Name), Kind: req.Kind, Target: strings.TrimSpace(req.Target),
		ExpectStatus: req.ExpectStatus, ExpectText: req.ExpectText, AllowRemote: req.AllowRemote,
		Enabled: req.Enabled == nil || *req.Enabled, GroupIDs: cleanIDs(req.GroupIDs), AgentIDs: cleanIDs(req.AgentIDs), CreatedBy: u.Username}
	var stored []string
	if id := r.PathValue("id"); id != "" {
		old, err := s.store.GetPatchProbe(ctx, id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if old == nil {
			http.Error(w, "no such probe", http.StatusNotFound)
			return
		}
		p.ID, stored = old.ID, old.GroupIDs
		if req.Enabled == nil {
			p.Enabled = old.Enabled
		}
	} else if all, err := s.store.ListPatchProbes(ctx); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	} else if len(all) >= patchProbeMax {
		http.Error(w, fmt.Sprintf("there are already %d probes", patchProbeMax), http.StatusConflict)
		return
	}
	if err := checkPatchProbe(p); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.requireKnownGroups(w, r, p.GroupIDs, stored) {
		return
	}
	for _, id := range p.AgentIDs {
		if s.agentByID(ctx, id) == nil {
			http.Error(w, "unknown endpoint "+id, http.StatusBadRequest)
			return
		}
	}
	saved, err := s.store.UpsertPatchProbe(ctx, p)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(ctx, auditEvent{Action: "patches.probe.save", Actor: u.Username, Target: p.Name, Severity: "notice",
		Detail: map[string]any{"id": p.ID, "kind": p.Kind, "target": p.Target, "allow_remote": p.AllowRemote, "enabled": p.Enabled,
			"group_ids": p.GroupIDs, "agent_ids": p.AgentIDs, "new": r.PathValue("id") == ""}})
	writeJSONResponse(w, saved)
}

func checkPatchProbe(p store.PatchProbe) error {
	switch {
	case p.Name == "":
		return fmt.Errorf("name is required")
	case utf8.RuneCountInString(p.Name) > 100 || len(p.Target) > 500 || len(p.ExpectText) > 200:
		return fmt.Errorf("a name is at most 100 characters, an address 500 and the expected text 200")
	case strings.ContainsFunc(p.Name+p.Target+p.ExpectText, unicode.IsControl):
		return fmt.Errorf("a probe cannot hold control characters")
	case len(p.GroupIDs) == 0 && len(p.AgentIDs) == 0:
		return fmt.Errorf("choose the groups or endpoints this probe is for")
	}
	return protoPatchProbe(p).Check()
}

func (s *Server) handleDeletePatchProbe(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPatchProbe(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if p == nil {
		http.Error(w, "no such probe", http.StatusNotFound)
		return
	}
	if err := s.store.DeletePatchProbe(r.Context(), p.ID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "patches.probe.delete", Actor: auth.CurrentUser(r.Context()).Username, Target: p.Name, Severity: "notice",
		Detail: map[string]any{"id": p.ID}})
	w.WriteHeader(http.StatusNoContent)
}

// resolvePatchProbeSave names every endpoint a save touches: those the
// probe covers now and those it would.
func resolvePatchProbeSave(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var req savePatchProbeRequest
	_ = json.Unmarshal(body, &req)
	sides := []store.PatchProbe{{GroupIDs: req.GroupIDs, AgentIDs: req.AgentIDs}}
	if r.PathValue("id") != "" {
		p, err := s.store.GetPatchProbe(r.Context(), r.PathValue("id"))
		if err != nil {
			return endpointAction{}, err
		}
		if p == nil {
			return endpointAction{}, httpError{http.StatusNotFound, "no such probe"}
		}
		sides = append(sides, *p)
	}
	return s.patchProbeAction("application probe "+req.Name, sides...), nil
}

func resolvePatchProbeDelete(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	p, err := s.store.GetPatchProbe(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if p == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such probe"}
	}
	return s.patchProbeAction("application probe "+p.Name, *p), nil
}

func (s *Server) patchProbeAction(summary string, sides ...store.PatchProbe) endpointAction {
	return endpointAction{Summary: summary, Fleet: func(ctx context.Context) ([]string, error) {
		var ids []string
		for _, p := range sides {
			set, err := s.patchProbeEndpoints(ctx, p)
			if err != nil {
				return nil, err
			}
			for id := range set {
				ids = append(ids, id)
			}
		}
		return cleanIDs(ids), nil
	}}
}

// uncheckedProbesNote is the line a patch job's transcript gets when it was
// sent with probes and its result says nothing about them: an agent before
// 1.10.0 ignores them, and silence must not read as a pass.
func (s *Server) uncheckedProbesNote(ctx context.Context, res proto.AgentActionResult) string {
	if res.Kind != "patch_apply" || res.Health != nil && len(res.Health.Probes) > 0 {
		return ""
	}
	n, err := s.store.ActionProbes(ctx, res.ActionID)
	if err != nil || n == 0 {
		return ""
	}
	why := "the job ended before they ran"
	if a := s.agentByID(ctx, res.AgentID); a != nil && versionIsNewer(patchProbeAgentVersion, a.AgentVersion) {
		why = fmt.Sprintf("agent %s does not run them (needs %s or newer)", a.AgentVersion, patchProbeAgentVersion)
	}
	return fmt.Sprintf("Application probes: %d not checked, %s.\n", n, why)
}
