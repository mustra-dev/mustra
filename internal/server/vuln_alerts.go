package server

// New-vulnerability events. After each scan, findings nobody has been told
// about go to the integrations taking "vulnerability" events, as one digest
// per severity tier rather than one message per CVE and endpoint: a scan can
// turn up hundreds of findings, and a fleet's worth of mail stops being read.
//
// A tier maps onto the severity floor every integration already has, so the
// same setting chooses "everything" or "only the big ones":
//
//	critical, or in CISA's KEV catalog   critical
//	high                                 warning
//	medium, or not rated yet             notice
//	low                                  info
//
// Each endpoint's finding is announced once, and again only if it moves to a
// higher tier: when OSV's details arrive for one that was unrated, or when
// CISA adds it to the catalog. The first scan after this existed only takes
// stock. Telling an operator about every finding the fleet already has is
// not news, and it is all on the Risk page.

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

const (
	settingVulnAlertsBaselined = "vuln_alerts.baselined"
	// The same first stock-taking for what mustra began to match later: the
	// packages of rpm distributions and Wolfi.
	settingVulnAlertsRPMBaselined = "vuln_alerts.rpm_baselined"
	// vulnAlertForget is how long a finding must be gone before its coming
	// back counts as new. Long enough that an endpoint offline for a month's
	// holiday does not announce everything again on its return.
	vulnAlertForget = 90 * 24 * time.Hour
	// vulnDigestRows is how many vulnerabilities a digest names.
	vulnDigestRows = 20
)

var vulnTierLabels = map[string]string{
	"critical": "critical", "warning": "high", "notice": "medium or unrated", "info": "low",
}

// vulnEventSeverity is the tier of a finding, as an event severity.
func vulnEventSeverity(severity string, kev bool) string {
	if kev {
		return "critical"
	}
	switch severity {
	case "critical":
		return "critical"
	case "high":
		return "warning"
	case "low":
		return "info"
	}
	return "notice"
}

type vulnFinding struct {
	store.AgentVulnRow
	Tier       string
	KEV        bool
	Ransomware bool
	EPSS       float64
}

// newVulnFindings picks what has not been announced at this tier or higher,
// and every finding's mark for the store. A package can appear twice for one
// vulnerability on an endpoint; the mark holds the higher tier.
func newVulnFindings(rows []store.AgentVulnRow, intel map[string]store.ExploitIntel, seen map[store.VulnAlertKey]int) ([]vulnFinding, map[store.VulnAlertKey]int) {
	var fresh []vulnFinding
	marks := make(map[store.VulnAlertKey]int, len(rows))
	for _, r := range rows {
		if r.Suppressed {
			continue
		}
		f := vulnFinding{AgentVulnRow: r}
		if x, ok := vulnIntel(r, intel); ok {
			f.KEV, f.Ransomware, f.EPSS = x.KEV, x.Ransomware, x.EPSS
		}
		f.Tier = vulnEventSeverity(r.Severity, f.KEV)
		rank := severityRank[f.Tier]
		key := store.VulnAlertKey{AgentID: r.AgentID, VulnID: r.VulnID}
		if prev, ok := seen[key]; !ok || rank > prev {
			fresh = append(fresh, f)
		}
		if prev, ok := marks[key]; !ok || rank > prev {
			marks[key] = rank
		}
	}
	return fresh, marks
}

// digestPlaces is what a digest's findings are in. For images, a finding's
// AgentID and Hostname hold the image's.
type digestPlaces struct {
	one, many, link string
	on              string // between a package and the first place
	count           string // the Detail field with how many
}

var (
	digestEndpoints = digestPlaces{one: "endpoint", many: "endpoints", link: "/risk", on: " on ", count: "endpoints"}
	digestImages    = digestPlaces{one: "container image", many: "container images", link: "/containers", on: " in image ", count: "images"}
)

// vulnDigests turns findings into one event per tier, the most severe first.
func vulnDigests(findings []vulnFinding, places digestPlaces) []integrationEvent {
	byTier := map[string]map[string][]vulnFinding{}
	for _, f := range findings {
		if byTier[f.Tier] == nil {
			byTier[f.Tier] = map[string][]vulnFinding{}
		}
		byTier[f.Tier][f.VulnID] = append(byTier[f.Tier][f.VulnID], f)
	}
	var out []integrationEvent
	for _, tier := range []string{"critical", "warning", "notice", "info"} {
		if len(byTier[tier]) > 0 {
			out = append(out, vulnDigest(tier, byTier[tier], places))
		}
	}
	return out
}

func vulnDigest(tier string, byVuln map[string][]vulnFinding, places digestPlaces) integrationEvent {
	ids := make([]string, 0, len(byVuln))
	endpoints := map[string]bool{}
	kev := 0
	for id, fs := range byVuln {
		ids = append(ids, id)
		if fs[0].KEV {
			kev++
		}
		for _, f := range fs {
			endpoints[f.AgentID] = true
		}
	}
	// Exploited first, then likeliest to be, then the most machines.
	sort.Slice(ids, func(i, j int) bool {
		a, b := byVuln[ids[i]], byVuln[ids[j]]
		if a[0].KEV != b[0].KEV {
			return a[0].KEV
		}
		if a[0].EPSS != b[0].EPSS {
			return a[0].EPSS > b[0].EPSS
		}
		if len(a) != len(b) {
			return len(a) > len(b)
		}
		return ids[i] < ids[j]
	})
	lines := make([]string, 0, vulnDigestRows+1)
	for _, id := range ids[:min(len(ids), vulnDigestRows)] {
		lines = append(lines, vulnDigestLine(id, byVuln[id], places.on))
	}
	if more := len(ids) - vulnDigestRows; more > 0 {
		lines = append(lines, fmt.Sprintf("… and %d more.", more))
	}
	noun, preposition := places.many, "on"
	if len(endpoints) == 1 {
		noun = places.one
	}
	if places == digestImages {
		preposition = "in"
	}
	title := fmt.Sprintf("%d new %s vulnerabilit%s %s %d %s", len(ids), vulnTierLabels[tier],
		map[bool]string{true: "y", false: "ies"}[len(ids) == 1], preposition, len(endpoints), noun)
	return integrationEvent{
		Type: "vulnerability", Title: title, Severity: tier, Link: places.link,
		Body: strings.Join(lines, "\n"),
		Detail: map[string]any{"kind": "new_findings", "vulnerabilities": len(ids), places.count: len(endpoints),
			"kev": kev, "ids": ids[:min(len(ids), 50)], "items": vulnDigestItems(ids[:min(len(ids), 50)], byVuln)},
	}
}

// vulnDigestItems is the same list as data, for an email template.
func vulnDigestItems(ids []string, byVuln map[string][]vulnFinding) []map[string]any {
	items := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		fs := byVuln[id]
		var hosts []string
		fixes := ""
		for _, f := range fs {
			fixes = addFixes(fixes, f.FixedVersion)
			if !containsString(hosts, f.Hostname) {
				hosts = append(hosts, f.Hostname)
			}
		}
		sort.Strings(hosts)
		items = append(items, map[string]any{"id": vulnDisplayName(id, fs[0]), "package": fs[0].PackageName, "hosts": hosts,
			"kev": fs[0].KEV, "ransomware": fs[0].Ransomware, "epss": fs[0].EPSS, "fixed": fixes})
	}
	return items
}

// vulnDisplayName is the name people search for, not a source's own
// (DEBIAN-CVE-…).
func vulnDisplayName(id string, f vulnFinding) string {
	if len(f.CVEIDs) > 0 {
		return f.CVEIDs[0]
	}
	return firstNonEmpty(cveFromID(id), id)
}

func vulnDigestLine(id string, fs []vulnFinding, preposition string) string {
	first := fs[0]
	name := vulnDisplayName(id, first)
	hosts := make([]string, 0, len(fs))
	fixes := ""
	for _, f := range fs {
		fixes = addFixes(fixes, f.FixedVersion)
		if !containsString(hosts, f.Hostname) {
			hosts = append(hosts, f.Hostname)
		}
	}
	sort.Strings(hosts)
	on := strings.Join(hosts[:min(len(hosts), 3)], ", ")
	if more := len(hosts) - 3; more > 0 {
		on += fmt.Sprintf(" and %d more", more)
	}
	line := fmt.Sprintf("- %s in %s%s%s", name, first.PackageName, preposition, on)
	var notes []string
	if first.KEV {
		notes = append(notes, "actively exploited (CISA KEV)")
	}
	if first.Ransomware {
		notes = append(notes, "used by ransomware")
	}
	// Below 1% rounds to a number that only looks like a signal.
	if first.EPSS >= 0.01 {
		notes = append(notes, fmt.Sprintf("EPSS %.0f%%", first.EPSS*100))
	}
	if fixes != "" {
		notes = append(notes, "fixed in "+fixes)
	}
	if len(notes) > 0 {
		line += ": " + strings.Join(notes, ", ")
	}
	return line
}

// announceNewVulnerabilities runs after a scan has stored its results. A
// failure here costs an alert, never the scan: it is logged, and what was not
// recorded is still new next time.
func (s *Server) announceNewVulnerabilities(ctx context.Context) error {
	rows, err := s.findings(ctx)
	if err != nil {
		return err
	}
	seen, err := s.store.ListVulnAlerts(ctx)
	if err != nil {
		return err
	}
	baselined, err := s.store.GetSetting(ctx, settingVulnAlertsBaselined)
	if err != nil {
		return err
	}
	quiet, err := s.newlyMatchedEndpoints(ctx, seen)
	if err != nil {
		return err
	}
	fresh, marks := newVulnFindings(rows, s.intelForRows(ctx, rows), seen)
	fresh = slices.DeleteFunc(fresh, func(f vulnFinding) bool {
		return f.Source == "" && (quiet.agents[f.AgentID] || quiet.epel[f.AgentID] && epelAdvisory(f.VulnID) ||
			quiet.kernels[f.AgentID] && strings.HasPrefix(f.PackageName, "linux-image-"))
	})
	maps.Copy(marks, quiet.marks)
	if err := s.store.RecordVulnAlerts(ctx, marks); err != nil {
		return err
	}
	if err := s.store.SetSetting(ctx, settingVulnAlertsRPMBaselined, "done", "system"); err != nil {
		return err
	}
	if baselined == "" {
		return s.store.SetSetting(ctx, settingVulnAlertsBaselined, "done", "system")
	}
	for _, ev := range vulnDigests(fresh, digestEndpoints) {
		s.emitEvent(ev)
	}
	return s.store.PruneVulnAlerts(ctx, time.Now().Add(-vulnAlertForget))
}

type newlyMatched struct {
	agents map[string]bool
	epel   map[string]bool // only its packages from EPEL
	// kernels are the ones whose Debian or Ubuntu kernel was not matched before.
	kernels map[string]bool
	marks   map[store.VulnAlertKey]int
}

// newlyMatchedEndpoints are the ones whose own packages this scan could look
// up for the first time: the server or the agent was upgraded, or a source
// began to cover the release. What is found on them was there before.
func (s *Server) newlyMatchedEndpoints(ctx context.Context, seen map[store.VulnAlertKey]int) (newlyMatched, error) {
	out := newlyMatched{agents: map[string]bool{}, epel: map[string]bool{}, kernels: map[string]bool{}, marks: map[store.VulnAlertKey]int{}}
	status, err := s.store.ListVulnScanStatus(ctx)
	if err != nil {
		return out, err
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return out, err
	}
	stocked, err := s.store.GetSetting(ctx, settingVulnAlertsRPMBaselined)
	if err != nil {
		return out, err
	}
	for _, a := range agents {
		st, ok := status[a.AgentID]
		if !ok {
			continue
		}
		key := store.VulnAlertKey{AgentID: a.AgentID, VulnID: store.AlertMatched}
		before, known := seen[key]
		kernelKey := store.VulnAlertKey{AgentID: a.AgentID, VulnID: store.AlertMatchedKernel}
		_, kernelKnown := seen[kernelKey]
		out.kernels[a.AgentID] = known && !kernelKnown
		out.marks[kernelKey] = 1
		// An endpoint seen before anything was said about EPEL has had its
		// packages left out until now.
		epelKey := store.VulnAlertKey{AgentID: a.AgentID, VulnID: store.AlertMatchedEPEL}
		if out.marks[epelKey] = 0; st.EPELUnmatched == "" {
			out.marks[epelKey] = 1
			epelBefore, epelKnown := seen[epelKey]
			out.epel[a.AgentID] = epelKnown && epelBefore == 0 || !epelKnown && known
		}
		out.marks[key] = 0
		if st.Unmatched != "" {
			continue
		}
		out.marks[key] = 1
		d := distroSourceOf(a.Platform, a.PlatformVersion, a.Arch)
		out.agents[a.AgentID] = known && before == 0 || !known && stocked == "" && (d.rpm || d.binary)
	}
	return out, nil
}
