package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Software bill of materials: what the agent's SBOM scan found inside each
// endpoint's installed software (internal/agent/sbom.go), filed per
// endpoint against component identities shared by the fleet
// (store/sbom.go), searched across the fleet, exported as CycloneDX 1.5
// or SPDX 2.3 (sbom_export.go), and looked up in OSV by the
// vulnerability scan (vulnscan.go), whose findings say they came from
// the SBOM.

// Bounds on what one report may carry, applied when it is received: an
// agent's own limits keep it far below these, so meeting one means the
// report was not written by a well-behaved agent.
const (
	sbomMaxComponents = 50_000
	sbomMaxErrors     = 50
	sbomMaxRoots      = 64
)

var sbomKinds = map[string]bool{"library": true, "application": true}

func clipUTF8(s string, n int) string {
	// Postgres stores no NUL, and one would cost the whole report.
	s = strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// normalizeSBOMReport bounds and cleans a report before it is stored.
func normalizeSBOMReport(raw json.RawMessage) (json.RawMessage, error) {
	var rep proto.SBOMReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, err
	}
	out := rep
	out.Components = make([]proto.SBOMComponent, 0, min(len(rep.Components), sbomMaxComponents))
	for _, c := range rep.Components {
		if len(out.Components) >= sbomMaxComponents {
			out.Truncated = true
			if out.TruncatedReason == "" {
				out.TruncatedReason = "more components than the server keeps"
			}
			break
		}
		if !slices.Contains(proto.SBOMEcosystems, c.Ecosystem) {
			continue
		}
		c.Name, c.Version = clipUTF8(strings.TrimSpace(c.Name), 512), clipUTF8(strings.TrimSpace(c.Version), 128)
		if c.Name == "" || c.Version == "" {
			continue
		}
		c.PURL, c.Path, c.Owner = clipUTF8(c.PURL, 1024), clipUTF8(c.Path, 4096), clipUTF8(c.Owner, 4096)
		c.License = clipUTF8(c.License, 256)
		if !strings.HasPrefix(c.PURL, "pkg:") {
			c.PURL = ""
		}
		if !sbomKinds[c.Kind] {
			c.Kind = "library"
		}
		if c.Managed != "os" {
			c.Managed = ""
		}
		out.Components = append(out.Components, c)
	}
	out.Images = normalizeSBOMImages(rep.Images)
	if len(out.Errors) > sbomMaxErrors {
		out.Errors = out.Errors[:sbomMaxErrors]
	}
	for i := range out.Errors {
		out.Errors[i] = clipUTF8(out.Errors[i], 500)
	}
	if len(out.Roots) > sbomMaxRoots {
		out.Roots = out.Roots[:sbomMaxRoots]
	}
	for i := range out.Roots {
		out.Roots[i] = clipUTF8(out.Roots[i], 1024)
	}
	out.TruncatedReason = clipUTF8(out.TruncatedReason, 200)
	if out.Trigger != "schedule" && out.Trigger != "request" {
		out.Trigger = ""
	}
	return json.Marshal(out)
}

// recordSBOMReport replaces the endpoint's components with the report's.
func (s *Server) recordSBOMReport(ctx context.Context, snap proto.SensorSnapshot, streamAt time.Time) error {
	var rep proto.SBOMReport
	if err := json.Unmarshal(snap.Data, &rep); err != nil {
		return fmt.Errorf("malformed sbom report: %w", err)
	}
	scannedAt := rep.ScannedAt
	if scannedAt.IsZero() || scannedAt.After(time.Now().Add(5*time.Minute)) {
		scannedAt = time.Now().UTC()
	}
	rows := make([]store.SBOMComponentRow, 0, len(rep.Components))
	for _, c := range rep.Components {
		rows = append(rows, store.SBOMComponentRow{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, PURL: c.PURL,
			License: c.License, Path: c.Path, Owner: c.Owner, Kind: c.Kind, Managed: c.Managed})
	}
	return s.store.ReplaceAgentSBOM(ctx, store.SBOMScan{
		AgentID: snap.AgentID, ScannedAt: scannedAt, DurationMS: rep.DurationMS, FilesExamined: rep.FilesExamined,
		Truncated: rep.Truncated, TruncatedReason: rep.TruncatedReason, Errors: rep.Errors, Roots: rep.Roots, Trigger: rep.Trigger,
		StreamAt: streamAt, Images: containerImagesOf(rep.Images),
	}, rows)
}

// ---- reading -------------------------------------------------------------

// sbomScanView is an endpoint's last SBOM scan.
type sbomScanView struct {
	ScannedAt     time.Time `json:"scanned_at"`
	ReceivedAt    time.Time `json:"received_at"`
	DurationMS    int64     `json:"duration_ms"`
	FilesExamined int       `json:"files_examined"`
	Components    int       `json:"components"`
	// Truncated: a limit ended the scan early, so the list is partial.
	Truncated       bool     `json:"truncated"`
	TruncatedReason string   `json:"truncated_reason,omitempty"`
	Errors          []string `json:"errors"`
	Roots           []string `json:"roots"`
	// Trigger is "schedule" or "request".
	Trigger string `json:"trigger,omitempty"`
	// ImagesRead is whether the endpoint reports what is inside its
	// containers' images (agent 1.12.0 and later); see GET
	// /api/containers/images.
	ImagesRead bool `json:"images_read"`
}

func sbomScanViewOf(sc *store.SBOMScan) *sbomScanView {
	if sc == nil {
		return nil
	}
	return &sbomScanView{ScannedAt: sc.ScannedAt, ReceivedAt: sc.ReceivedAt, DurationMS: sc.DurationMS, FilesExamined: sc.FilesExamined,
		Components: sc.Components, Truncated: sc.Truncated, TruncatedReason: sc.TruncatedReason, Errors: nonNil(sc.Errors),
		Roots: nonNil(sc.Roots), Trigger: sc.Trigger, ImagesRead: sc.ImagesRead}
}

// sbomComponentView is one component found in one place on an endpoint.
type sbomComponentView struct {
	ID        int64  `json:"id"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
	License   string `json:"license,omitempty"`
	Path      string `json:"path"`
	Owner     string `json:"owner,omitempty"`
	// Kind is "library" or "application".
	Kind string `json:"kind"`
	// Managed is "os" for what the operating system's package manager
	// installed; those are not looked up for vulnerabilities here.
	Managed string `json:"managed,omitempty"`
	// Vulns is how many open vulnerability findings the component has on
	// this endpoint.
	Vulns int `json:"vulns"`
}

// sbomEndpointResponse is what GET /api/agents/{id}/sbom answers.
type sbomEndpointResponse struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	// Scan is null until the endpoint has reported an SBOM scan.
	Scan       *sbomScanView       `json:"scan"`
	Components []sbomComponentView `json:"components"`
	// Ecosystems counts components by ecosystem.
	Ecosystems map[string]int `json:"ecosystems"`
	// Vulnerable counts components with at least one open finding.
	Vulnerable int `json:"vulnerable"`
}

func (s *Server) sbomAgent(ctx context.Context, id string) (*store.AgentRecord, error) {
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	for i := range agents {
		if agents[i].AgentID == id {
			return &agents[i], nil
		}
	}
	return nil, nil
}

// GET /api/agents/{id}/sbom
func (s *Server) handleAgentSBOM(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	agent, err := s.sbomAgent(ctx, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if agent == nil {
		http.Error(w, "no endpoint with that id is in inventory", http.StatusNotFound)
		return
	}
	scan, err := s.store.GetSBOMScan(ctx, agent.AgentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, err := s.store.ListAgentSBOM(ctx, agent.AgentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	vulns, err := s.store.SBOMVulnCounts(ctx, agent.AgentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp := sbomEndpointResponse{AgentID: agent.AgentID, Hostname: agent.Hostname, Scan: sbomScanViewOf(scan),
		Components: make([]sbomComponentView, 0, len(rows)), Ecosystems: map[string]int{}}
	vulnerable := map[int64]bool{}
	for _, c := range rows {
		n := vulns[c.AgentID+"\x00"+c.Ecosystem+"\x00"+c.Name+"\x00"+c.Version]
		if n > 0 {
			vulnerable[c.ComponentID] = true
		}
		resp.Ecosystems[c.Ecosystem]++
		resp.Components = append(resp.Components, sbomComponentView{ID: c.ComponentID, Ecosystem: c.Ecosystem, Name: c.Name,
			Version: c.Version, PURL: c.PURL, License: c.License, Path: c.Path, Owner: c.Owner, Kind: c.Kind, Managed: c.Managed, Vulns: n})
	}
	resp.Vulnerable = len(vulnerable)
	writeJSONResponse(w, resp)
}

// sbomTargets resolves the group_id query parameter: nil for the whole
// fleet, the group's members otherwise (empty for a group that no longer
// exists, never "everything").
func (s *Server) sbomTargets(ctx context.Context, r *http.Request) ([]string, error) {
	gid := strings.TrimSpace(r.URL.Query().Get("group_id"))
	if gid == "" {
		return nil, nil
	}
	members, err := s.groupMembers(ctx, []string{gid})
	if err != nil {
		return nil, err
	}
	if members == nil {
		members = []string{}
	}
	return members, nil
}

// sbomFleetSummary describes the SBOM coverage of the fleet or a group.
type sbomFleetSummary struct {
	Endpoints        int `json:"endpoints"`
	EndpointsScanned int `json:"endpoints_scanned"`
	// Truncated counts endpoints whose last scan was cut short by a limit.
	Truncated  int `json:"truncated"`
	Identities int `json:"identities"`
	Places     int `json:"places"`
	// Ecosystems counts distinct component identities by ecosystem.
	Ecosystems map[string]int `json:"ecosystems"`
	// Vulnerable counts component identities with an open finding.
	Vulnerable int        `json:"vulnerable"`
	LastScanAt *time.Time `json:"last_scan_at,omitempty"`
}

// sbomComponentSummaryView is one component identity and how widely it is
// installed.
type sbomComponentSummaryView struct {
	ID        int64  `json:"id"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
	License   string `json:"license,omitempty"`
	Endpoints int    `json:"endpoints"`
	Places    int    `json:"places"`
	// Vulns is how many distinct open vulnerabilities this version has.
	Vulns int `json:"vulns"`
}

// sbomSearchResponse is what GET /api/sbom/components answers.
type sbomSearchResponse struct {
	Summary    sbomFleetSummary           `json:"summary"`
	Components []sbomComponentSummaryView `json:"components"`
	// More is set when more components matched than were returned.
	More bool `json:"more"`
	// ImageComponents are matches inside container images. They are not on
	// the endpoint itself and in none of the counts above. Images are the
	// images they name.
	ImageComponents []sbomImageComponentView `json:"image_components"`
	Images          []containerImageRow      `json:"images"`
	// MoreImageComponents is set when there were more than returned.
	MoreImageComponents bool `json:"more_image_components"`
}

const (
	sbomSearchDefaultLimit = 200
	sbomSearchMaxLimit     = 2000
)

// GET /api/sbom/components?q=&ecosystem=&version=&vulnerable=&group_id=&limit=
func (s *Server) handleSBOMSearch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	eco := q.Get("ecosystem")
	if eco != "" && !slices.Contains(proto.SBOMEcosystems, eco) {
		http.Error(w, "unknown ecosystem; one of "+strings.Join(proto.SBOMEcosystems, ", "), http.StatusBadRequest)
		return
	}
	constraint, err := parseVersionConstraint(q.Get("version"))
	if err != nil {
		http.Error(w, "version: "+err.Error(), http.StatusBadRequest)
		return
	}
	limit := sbomSearchDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > sbomSearchMaxLimit {
			http.Error(w, fmt.Sprintf("limit must be 1 to %d", sbomSearchMaxLimit), http.StatusBadRequest)
			return
		}
		limit = n
	}
	onlyVulnerable := q.Get("vulnerable") == "true" || q.Get("vulnerable") == "1"
	targets, err := s.sbomTargets(ctx, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	summary, err := s.sbomSummary(ctx, targets)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	vulnerable, err := s.store.SBOMVulnerableComponents(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The version filter and the vulnerable filter run here, so the
	// database is asked for enough identities to fill the page after them.
	fetch := limit + 1
	if len(constraint) > 0 || onlyVulnerable {
		fetch = 50_000
	}
	found, err := s.store.SearchSBOMComponents(ctx, store.SBOMSearch{Name: q.Get("q"), Ecosystem: eco, AgentIDs: targets, Limit: fetch})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp := sbomSearchResponse{Summary: summary, Components: []sbomComponentSummaryView{},
		ImageComponents: []sbomImageComponentView{}, Images: []containerImageRow{}}
	for _, c := range found {
		if len(constraint) > 0 && !constraint.matches(c.Version) {
			continue
		}
		n := vulnerable[c.Ecosystem+"\x00"+c.Name+"\x00"+c.Version]
		if onlyVulnerable && n == 0 {
			continue
		}
		if len(resp.Components) == limit {
			resp.More = true
			break
		}
		resp.Components = append(resp.Components, sbomComponentSummaryView{ID: c.ID, Ecosystem: c.Ecosystem, Name: c.Name,
			Version: c.Version, PURL: c.PURL, License: c.License, Endpoints: c.Endpoints, Places: c.Places, Vulns: n})
	}
	// Vulnerable first, then most widely installed: the order an operator
	// works through them.
	sort.SliceStable(resp.Components, func(i, j int) bool {
		a, b := resp.Components[i], resp.Components[j]
		if (a.Vulns > 0) != (b.Vulns > 0) {
			return a.Vulns > 0
		}
		return a.Endpoints > b.Endpoints
	})
	if err := s.searchImageComponents(ctx, &resp, store.SBOMSearch{Name: q.Get("q"), Ecosystem: eco, AgentIDs: targets, Limit: limit}, constraint, onlyVulnerable); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, resp)
}

func (s *Server) sbomSummary(ctx context.Context, targets []string) (sbomFleetSummary, error) {
	sum := sbomFleetSummary{Ecosystems: map[string]int{}}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return sum, err
	}
	in := func(id string) bool { return targets == nil || slices.Contains(targets, id) }
	for _, a := range agents {
		if in(a.AgentID) {
			sum.Endpoints++
		}
	}
	scans, err := s.store.ListSBOMScans(ctx)
	if err != nil {
		return sum, err
	}
	for _, sc := range scans {
		if !in(sc.AgentID) {
			continue
		}
		sum.EndpointsScanned++
		if sc.Truncated {
			sum.Truncated++
		}
		if sum.LastScanAt == nil || sc.ScannedAt.After(*sum.LastScanAt) {
			t := sc.ScannedAt
			sum.LastScanAt = &t
		}
	}
	counts, err := s.store.SBOMEcosystemCounts(ctx, targets)
	if err != nil {
		return sum, err
	}
	for _, c := range counts {
		sum.Ecosystems[c.Ecosystem] = c.Identities
		sum.Identities += c.Identities
		sum.Places += c.Places
	}
	vulnerable, err := s.store.SBOMVulnerableComponents(ctx)
	if err != nil {
		return sum, err
	}
	if targets == nil {
		sum.Vulnerable = len(vulnerable)
	} else {
		// In a group, only what its own endpoints carry.
		perAgent, err := s.store.SBOMVulnCounts(ctx, "")
		if err != nil {
			return sum, err
		}
		seen := map[string]bool{}
		for key := range perAgent {
			agent, rest, _ := strings.Cut(key, "\x00")
			if slices.Contains(targets, agent) {
				seen[rest] = true
			}
		}
		sum.Vulnerable = len(seen)
	}
	return sum, nil
}

// sbomPlaceView is one place a component is installed.
type sbomPlaceView struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Online   bool   `json:"online"`
	Path     string `json:"path"`
	Owner    string `json:"owner,omitempty"`
	Kind     string `json:"kind"`
	Managed  string `json:"managed,omitempty"`
}

// sbomComponentPlacesResponse is what GET
// /api/sbom/components/{id}/endpoints answers.
type sbomComponentPlacesResponse struct {
	Component sbomComponentSummaryView `json:"component"`
	Places    []sbomPlaceView          `json:"places"`
	// More is set when there were more places than returned.
	More bool `json:"more"`
	// Vulnerabilities lists the open findings on this version, by ID.
	Vulnerabilities []string `json:"vulnerabilities"`
}

const sbomPlacesLimit = 5000

// GET /api/sbom/components/{id}/endpoints?group_id=
func (s *Server) handleSBOMComponentPlaces(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid component id", http.StatusBadRequest)
		return
	}
	targets, err := s.sbomTargets(ctx, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, err := s.store.ListSBOMPlaces(ctx, []int64{id}, targets, sbomPlacesLimit+1)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(rows) == 0 {
		http.Error(w, "no endpoint carries that component", http.StatusNotFound)
		return
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	byID := map[string]store.AgentRecord{}
	for _, a := range agents {
		byID[a.AgentID] = a
	}
	resp := sbomComponentPlacesResponse{Places: []sbomPlaceView{}, Vulnerabilities: []string{}}
	first := rows[0]
	resp.Component = sbomComponentSummaryView{ID: first.ComponentID, Ecosystem: first.Ecosystem, Name: first.Name,
		Version: first.Version, PURL: first.PURL, License: first.License}
	endpoints := map[string]bool{}
	for i, p := range rows {
		if i == sbomPlacesLimit {
			resp.More = true
			break
		}
		a := byID[p.AgentID]
		endpoints[p.AgentID] = true
		resp.Places = append(resp.Places, sbomPlaceView{AgentID: p.AgentID, Hostname: a.Hostname, OS: a.OS, Online: a.Online,
			Path: p.Path, Owner: p.Owner, Kind: p.Kind, Managed: p.Managed})
	}
	resp.Component.Endpoints, resp.Component.Places = len(endpoints), len(resp.Places)
	vulns, err := s.store.ListAllAgentVulnerabilities(ctx)
	if err == nil {
		seen := map[string]bool{}
		for _, v := range vulns {
			if v.Source == vulnSourceSBOM && !v.Suppressed && v.Ecosystem == first.Ecosystem && v.PackageName == first.Name &&
				v.PackageVersion == first.Version && !seen[v.VulnID] {
				seen[v.VulnID] = true
				resp.Vulnerabilities = append(resp.Vulnerabilities, v.VulnID)
			}
		}
		sort.Strings(resp.Vulnerabilities)
		resp.Component.Vulns = len(resp.Vulnerabilities)
	}
	writeJSONResponse(w, resp)
}

// ---- rescanning ----------------------------------------------------------

// sbomScanRequest is the body of POST /api/sbom/scan: the endpoints to
// rescan, or the computer groups whose members to rescan; neither means
// every endpoint.
type sbomScanRequest struct {
	AgentIDs *[]string `json:"agent_ids,omitempty"`
	GroupIDs []string  `json:"group_ids,omitempty"`
}

// sbomScanProblem names an endpoint a rescan did not start on, and why.
type sbomScanProblem struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	Reason   string `json:"reason"`
}

// sbomScanResponse is what POST /api/sbom/scan answers. Started means
// the endpoint began scanning; its report arrives when the scan ends
// (minutes, on a large disk).
type sbomScanResponse struct {
	Asked   int `json:"asked"`
	Started int `json:"started"`
	// Offline endpoints were not asked; they scan on their own schedule.
	Offline int `json:"offline"`
	// NotStarted lists endpoints that did not answer or refused, with
	// the reason (an agent too old to scan says so).
	NotStarted []sbomScanProblem `json:"not_started"`
}

const sbomScanMaxTargets = 10_000

// POST /api/sbom/scan
func (s *Server) handleSBOMScan(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req sbomScanRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var wanted map[string]bool
	switch {
	case req.AgentIDs != nil:
		// Named endpoints, or what the gate left of the fleet after
		// narrowing it to the caller's reach.
		if len(*req.AgentIDs) == 0 {
			http.Error(w, "no endpoint in reach to rescan", http.StatusBadRequest)
			return
		}
		wanted = map[string]bool{}
		for _, id := range *req.AgentIDs {
			wanted[id] = true
		}
	case len(req.GroupIDs) > 0:
		members, err := s.groupMembers(ctx, req.GroupIDs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// A deleted or empty group rescans nothing, never everything.
		if len(members) == 0 {
			http.Error(w, "those groups have no endpoints (or no longer exist)", http.StatusBadRequest)
			return
		}
		wanted = map[string]bool{}
		for _, id := range members {
			wanted[id] = true
		}
	}
	var targets []store.AgentRecord
	resp := sbomScanResponse{NotStarted: []sbomScanProblem{}}
	for _, a := range agents {
		if wanted != nil && !wanted[a.AgentID] {
			continue
		}
		if !a.Managed {
			continue
		}
		resp.Asked++
		if !a.Online {
			resp.Offline++
			continue
		}
		targets = append(targets, a)
	}
	if resp.Asked == 0 {
		http.Error(w, "no such endpoint in inventory", http.StatusNotFound)
		return
	}
	if len(targets) > sbomScanMaxTargets {
		http.Error(w, "too many endpoints for one rescan; choose a group", http.StatusBadRequest)
		return
	}
	who := auth.CurrentUser(ctx).Username
	targetDesc := "the fleet"
	if wanted != nil {
		targetDesc = fmt.Sprintf("%d endpoint(s)", resp.Asked)
	}
	ids := make([]string, 0, len(targets))
	for _, a := range targets {
		ids = append(ids, a.AgentID)
	}
	detail := map[string]any{"endpoints": len(targets), "offline": resp.Offline}
	if len(ids) <= 50 {
		detail["agent_ids"] = ids
	}
	if len(req.GroupIDs) > 0 && req.AgentIDs == nil {
		detail["group_ids"] = req.GroupIDs
	}
	auditEv := auditEvent{Action: "sbom.scan", Actor: who, Target: targetDesc, Detail: detail}
	if len(targets) == 1 {
		auditEv.AgentID, auditEv.Target = targets[0].AgentID, targets[0].Hostname
	}
	// Recorded before anything is sent, like every endpoint action.
	s.audit(ctx, auditEv)

	payload, _ := json.Marshal(proto.AgentCommand{Cmd: "sbom_scan"})
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for _, a := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(a store.AgentRecord) {
			defer wg.Done()
			defer func() { <-sem }()
			reason := ""
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			msg, err := s.nc.RequestWithContext(rctx, bnats.Cmd(a.AgentID), payload)
			cancel()
			if err != nil {
				reason = "did not answer"
			} else {
				var res proto.AgentCommandResult
				switch {
				case json.Unmarshal(msg.Data, &res) != nil:
					reason = "malformed answer"
				case !res.OK && strings.HasPrefix(res.Error, "unknown command"):
					reason = "agent " + a.AgentVersion + " cannot scan for an SBOM; upgrade it"
				case !res.OK:
					reason = res.Error
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if reason == "" {
				resp.Started++
				return
			}
			resp.NotStarted = append(resp.NotStarted, sbomScanProblem{AgentID: a.AgentID, Hostname: a.Hostname, Reason: reason})
		}(a)
	}
	wg.Wait()
	sort.Slice(resp.NotStarted, func(i, j int) bool { return resp.NotStarted[i].Hostname < resp.NotStarted[j].Hostname })
	writeJSONResponse(w, resp)
}
