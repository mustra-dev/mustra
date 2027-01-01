package server

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// This file backs the Risk & Compliance page and the home dashboard's
// "Risk and Compliance" group — a real vulnerability count/severity
// breakdown built from OSV.dev matches (see vulnscan.go), never a
// synthesized score.

type riskVulnRow struct {
	AgentID        string   `json:"agent_id"`
	Hostname       string   `json:"hostname"`
	OS             string   `json:"os"`
	Site           string   `json:"site"`
	PackageName    string   `json:"package_name"`
	PackageVersion string   `json:"package_version"`
	VulnID         string   `json:"vuln_id"`
	Severity       string   `json:"severity"`
	Summary        string   `json:"summary"`
	CVEIDs         []string `json:"cve_ids"`
	FixedVersion   string   `json:"fixed_version,omitempty"`
	CheckedAt      string   `json:"checked_at"`
	KEV            bool     `json:"kev,omitempty"`
	Ransomware     bool     `json:"ransomware,omitempty"`
	EPSS           float64  `json:"epss,omitempty"`
	// Source is "sbom" for a finding on a component the SBOM scan found
	// inside installed software (Ecosystem then names its ecosystem), and
	// absent for an installed OS package.
	Source    string `json:"source,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
}

type riskAgentSummary struct {
	AgentID       string `json:"agent_id"`
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	Site          string `json:"site"`
	VulnCount     int    `json:"vuln_count"`
	CriticalCount int    `json:"critical_count"`
	HighCount     int    `json:"high_count"`
}

type riskSummaryResponse struct {
	LastScanAt      *string            `json:"last_scan_at"`
	SeverityCounts  map[string]int     `json:"severity_counts"` // critical/high/medium/low/unknown
	Vulnerabilities []riskVulnRow      `json:"vulnerabilities"`
	Agents          []riskAgentSummary `json:"agents"`
	// Suppressed says how many findings the distribution's own security
	// team accounts for — surfaced rather than silently dropped, so the
	// number is visible and the filtering is auditable rather than the
	// list just mysteriously shrinking.
	Suppressed int `json:"suppressed"`
	// Unmatched are the endpoints whose own packages were not, or not all,
	// looked up. Without findings they are not shown to be free of
	// vulnerabilities.
	Unmatched []unmatchedEndpoint `json:"unmatched"`
	// Grouped has one entry per vulnerability instead of the one per endpoint
	// and package in vulnerabilities, which is then empty. Only with
	// view=grouped.
	Grouped []riskVulnGroup `json:"grouped,omitempty"`
	// TopPackages are the packages with the most findings, most first. Only
	// with view=overview, which lists no vulnerabilities.
	TopPackages []riskPackageCount `json:"top_packages,omitempty"`
}

// The values of GET /api/risk's view, apart from none.
const (
	riskViewGrouped  = "grouped"
	riskViewOverview = "overview"
	riskTopPackages  = 10
)

// riskVulnGroup is one vulnerability on the fleet.
type riskVulnGroup struct {
	VulnID     string   `json:"vuln_id"`
	Severity   string   `json:"severity"`
	Summary    string   `json:"summary"`
	CVEIDs     []string `json:"cve_ids"`
	KEV        bool     `json:"kev,omitempty"`
	Ransomware bool     `json:"ransomware,omitempty"`
	EPSS       float64  `json:"epss,omitempty"`
	Source     string   `json:"source,omitempty"`
	Ecosystem  string   `json:"ecosystem,omitempty"`
	// Packages is on how many endpoints each affected package was found.
	Packages []riskPackageCount `json:"packages"`
	// Endpoints are the affected ones, as positions in agents.
	Endpoints []int `json:"endpoints"`
	// lastAt is, for each of Packages, the last endpoint counted.
	lastAt []int
}

type riskPackageCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// findings is every open finding of the fleet, without the endpoints that
// left it. The pages that show them ask several routes at once; those share
// one reading, begun after the request so that nothing written before it is
// missing. The rows are shared and must not be changed.
func (s *Server) findings(ctx context.Context) ([]store.AgentVulnRow, error) {
	return s.findingsView.get(ctx, "", 0, func(ctx context.Context) ([]store.AgentVulnRow, error) {
		return s.fleetFindings(ctx, store.FindingFilter{})
	})
}

func (s *Server) fleetFindings(ctx context.Context, filter store.FindingFilter) ([]store.AgentVulnRow, error) {
	rows, err := s.store.ListAgentFindings(ctx, filter)
	if err != nil {
		return nil, err
	}
	gone, err := s.store.GoneAgents(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(rows, func(r store.AgentVulnRow) bool { return gone[r.AgentID] }), nil
}

// fleetAgents is every endpoint that counts as part of the fleet: not one
// retired by hand, or quiet for so long that it is taken for gone.
func (s *Server) fleetAgents(ctx context.Context) ([]store.AgentRecord, error) {
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	gone, err := s.store.GoneAgents(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(agents, func(a store.AgentRecord) bool { return gone[a.AgentID] }), nil
}

func (s *Server) handleRiskSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := store.FindingFilter{AgentID: q.Get("agent_id"), VulnID: q.Get("vuln_id")}
	view := q.Get("view")
	if view != "" && view != riskViewGrouped && view != riskViewOverview {
		http.Error(w, `view is "grouped", "overview" or left out`, http.StatusBadRequest)
		return
	}
	rows, suppressed, err := s.riskFindings(r.Context(), filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var intel map[string]store.ExploitIntel
	if view != riskViewOverview {
		intel = s.intelForRows(r.Context(), rows)
	}
	out, err := s.riskSummary(r.Context(), rows, intel, view, filter.AgentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out.Suppressed = suppressed
	writeJSONResponse(w, out)
}

// riskFindings is the open findings and how many the distributions ruled out.
// Those stay in the database for audit but never reach the page's counts:
// showing several hundred CVEs a distribution has already fixed is how a
// vulnerability list stops being read at all.
func (s *Server) riskFindings(ctx context.Context, filter store.FindingFilter) (rows []store.AgentVulnRow, suppressed int, err error) {
	var countErr error
	var wg sync.WaitGroup
	wg.Go(func() { suppressed, countErr = s.store.CountSuppressedFindings(ctx, filter) })
	switch {
	case filter == (store.FindingFilter{}):
		rows, err = s.findings(ctx)
	case filter.AgentID == "":
		rows, err = s.fleetFindings(ctx, filter)
	default: // its own page shows what it last reported
		rows, err = s.store.ListAgentFindings(ctx, filter)
	}
	wg.Wait()
	return rows, suppressed, cmp.Or(err, countErr)
}

// riskSummary is GET /api/risk's answer about rows, but for what was ruled out.
// agentID is the endpoint asked about, if any.
func (s *Server) riskSummary(ctx context.Context, rows []store.AgentVulnRow, intel map[string]store.ExploitIntel, view, agentID string) (out riskSummaryResponse, err error) {
	severityCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
	agents := []riskAgentSummary{}
	agentAt := map[string]int{}
	vulnRows := []riskVulnRow{}
	var groups []riskVulnGroup
	groupAt := map[string]int{}
	packages := map[string]int{}

	for _, row := range rows {
		sev := row.Severity
		if sev == "" {
			sev = "unknown"
		}
		severityCounts[sev]++

		at, ok := agentAt[row.AgentID]
		if !ok {
			at = len(agents)
			agentAt[row.AgentID] = at
			agents = append(agents, riskAgentSummary{AgentID: row.AgentID, Hostname: row.Hostname, OS: row.OS, Site: row.Site})
		}
		as := &agents[at]
		as.VulnCount++
		if sev == "critical" {
			as.CriticalCount++
		} else if sev == "high" {
			as.HighCount++
		}

		switch view {
		case riskViewOverview:
			packages[row.PackageName]++
			continue
		case riskViewGrouped:
			i, ok := groupAt[row.VulnID]
			if !ok {
				i = len(groups)
				groupAt[row.VulnID] = i
				g := riskVulnGroup{VulnID: row.VulnID, Severity: sev, Summary: row.Summary, CVEIDs: nonNil(row.CVEIDs)}
				if x, ok := vulnIntel(row, intel); ok {
					g.KEV, g.Ransomware, g.EPSS = x.KEV, x.Ransomware, x.EPSS
				}
				groups = append(groups, g)
			}
			groups[i].add(row, at)
			continue
		}

		vulnRows = append(vulnRows, newRiskVulnRow(row, intel))
	}

	var lastScan *string
	if t, err := s.store.GetLastVulnScan(ctx); err == nil && t != nil {
		f := t.UTC().Format("2006-01-02T15:04:05.000Z")
		lastScan = &f
	}

	unmatched, err := s.unmatchedEndpoints(ctx, agentID)
	if err != nil {
		return out, err
	}
	return riskSummaryResponse{
		Unmatched:  unmatched,
		LastScanAt: lastScan, SeverityCounts: severityCounts, Vulnerabilities: vulnRows,
		Agents: agents, Grouped: groups, TopPackages: mostFound(packages),
	}, nil
}

func mostFound(packages map[string]int) []riskPackageCount {
	out := make([]riskPackageCount, 0, len(packages))
	for name, n := range packages {
		out = append(out, riskPackageCount{Name: name, Count: n})
	}
	slices.SortFunc(out, func(a, b riskPackageCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
	return out[:min(len(out), riskTopPackages)]
}

func newRiskVulnRow(row store.AgentVulnRow, intel map[string]store.ExploitIntel) riskVulnRow {
	out := riskVulnRow{
		AgentID: row.AgentID, Hostname: row.Hostname, OS: row.OS, Site: row.Site,
		PackageName: row.PackageName, PackageVersion: row.PackageVersion,
		VulnID: row.VulnID, Severity: cmp.Or(row.Severity, "unknown"), Summary: row.Summary, CVEIDs: nonNil(row.CVEIDs),
		FixedVersion: row.FixedVersion,
		CheckedAt:    row.CheckedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
		Source:       row.Source, Ecosystem: row.Ecosystem,
	}
	if x, ok := vulnIntel(row, intel); ok {
		out.KEV, out.Ransomware, out.EPSS = x.KEV, x.Ransomware, x.EPSS
	}
	return out
}

// add counts one finding, on the endpoint at position at. The rows come one
// endpoint after the other, so one that was counted already is the last.
func (g *riskVulnGroup) add(row store.AgentVulnRow, at int) {
	if row.Source != "" {
		g.Source, g.Ecosystem = row.Source, row.Ecosystem
	}
	if n := len(g.Endpoints); n == 0 || g.Endpoints[n-1] != at {
		g.Endpoints = append(g.Endpoints, at)
	}
	for i := range g.Packages {
		if g.Packages[i].Name == row.PackageName {
			// Once, however many versions of it are installed side by side.
			if g.lastAt[i] != at {
				g.Packages[i].Count++
				g.lastAt[i] = at
			}
			return
		}
	}
	g.Packages = append(g.Packages, riskPackageCount{Name: row.PackageName, Count: 1})
	g.lastAt = append(g.lastAt, at)
}

// riskScanNowResponse is what POST /api/risk/scan answers.
type riskScanNowResponse struct {
	OK bool `json:"ok"`
}

// handleRiskScanNow triggers an immediate fleet-wide vulnerability scan
// instead of waiting for the next 6-hour tick — runs synchronously and can
// take a little while on a large fleet's first scan (fetching details for
// every newly-seen vulnerability), same tradeoff as the Patches tab's
// "Deploy now".
func (s *Server) handleRiskScanNow(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r.Context())
	s.logger.Info("risk scan requested", "requested_by", u.Username)

	// Detached from the request: following every page of a source package
	// such as Debian's linux can outlast a proxy's wait (Cloudflare gives
	// up at about 100 seconds), and a scan cancelled with the request
	// would be lost. It finishes either way; the page shows it next load.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
	defer cancel()
	if err := s.runVulnScan(ctx); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, riskScanNowResponse{OK: true})
}
