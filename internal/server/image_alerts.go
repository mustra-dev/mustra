package server

import (
	"context"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/store"
)

// New vulnerabilities in container images go out as those of endpoints do
// (vuln_alerts.go), in digests of their own: what brings the fix is a newer
// image, not a patch.
//
// A finding is announced once per image, however many containers and endpoints
// run it. An image is known by each of its names and by its ID, so neither a
// rebuild under the same tag nor another tag of the same image repeats what
// was said.

// settingVulnAlertsImagesBaselined: the first scan with images takes stock.
const settingVulnAlertsImagesBaselined = "vuln_alerts.images_baselined"

type alertImage struct {
	keys    []string // what it is known by
	name    string
	matched bool // all of its packages could be looked up
	epel    bool // and those from EPEL
}

// alertImageOf returns nil for an image no scan has looked up yet.
func alertImageOf(im store.ContainerImage, hostname string) *alertImage {
	if im.Content.MatchedAt == nil {
		return nil
	}
	out := &alertImage{matched: !im.Content.PackagesUnmatched && im.Content.UnmatchedReason == "", epel: im.Content.EPELUnmatched == ""}
	// What a user's own engine calls an image is the user's word: it must not
	// be able to silence another's.
	own, whose := "", ""
	if im.EngineUser != "" {
		own = im.AgentID + "\x1f" + im.EngineUser + "\x1f"
		whose = " (" + im.EngineUser + " on " + hostname + ")"
	}
	for _, n := range append([]string{im.ImageID}, im.Names...) {
		out.keys = append(out.keys, own+n)
	}
	if out.name = strings.TrimPrefix(im.ImageID, "sha256:"); len(out.name) > 12 {
		out.name = out.name[:12]
	}
	if len(im.Names) > 0 {
		out.name = im.Names[0]
	}
	out.name += whose
	return out
}

// newImageFindings picks what has not been announced for an image under any of
// its keys, and every mark for the store.
func newImageFindings(images []store.ContainerImage, hostname func(agentID string) string, open []store.OpenImageVulnerability,
	intel map[string]store.ExploitIntel, seen map[store.VulnAlertKey]int) ([]vulnFinding, map[store.VulnAlertKey]int) {
	byContent := map[int64][]store.OpenImageVulnerability{}
	for _, v := range open {
		byContent[v.ContentID] = append(byContent[v.ContentID], v)
	}
	// The same image on another endpoint is the same news.
	told := map[store.VulnAlertKey]int{}
	marks := map[store.VulnAlertKey]int{}
	mark := func(keys []string, vulnID string, rank int) {
		for _, k := range keys {
			at := store.VulnAlertKey{AgentID: k, VulnID: vulnID}
			if prev, ok := marks[at]; !ok || rank > prev {
				marks[at] = rank
			}
		}
	}
	highest := func(in map[store.VulnAlertKey]int, keys []string, vulnID string) (int, bool) {
		best, found := 0, false
		for _, k := range keys {
			if rank, ok := in[store.VulnAlertKey{AgentID: k, VulnID: vulnID}]; ok {
				best, found = max(best, rank), true
			}
		}
		return best, found
	}
	var fresh []vulnFinding
	for _, im := range images {
		a := alertImageOf(im, hostname(im.AgentID))
		if a == nil {
			continue
		}
		before, known := highest(seen, a.keys, store.AlertMatched)
		// Its packages could not be looked up until now, so what is found was
		// there before.
		quiet := known && before == 0 && a.matched
		matched := 0
		if a.matched {
			matched = 1
		}
		mark(a.keys, store.AlertMatched, matched)
		epelBefore, epelKnown := highest(seen, a.keys, store.AlertMatchedEPEL)
		quietEPEL := a.epel && (epelKnown && epelBefore == 0 || !epelKnown && known)
		epel := 0
		if a.epel {
			epel = 1
		}
		mark(a.keys, store.AlertMatchedEPEL, epel)
		for _, v := range byContent[im.ContentID] {
			f := vulnFinding{AgentVulnRow: store.AgentVulnRow{AgentID: a.keys[len(a.keys)-1], Hostname: a.name, PackageName: v.PackageName,
				PackageVersion: v.PackageVersion, VulnID: v.VulnID, Severity: v.Severity, FixedVersion: v.FixedVersion, CVEIDs: v.CVEIDs}}
			if x, ok := vulnIntel(f.AgentVulnRow, intel); ok {
				f.KEV, f.Ransomware, f.EPSS = x.KEV, x.Ransomware, x.EPSS
			}
			f.Tier = vulnEventSeverity(v.Severity, f.KEV)
			rank := severityRank[f.Tier]
			mark(a.keys, v.VulnID, rank)
			if prev, ok := highest(seen, a.keys, v.VulnID); ok && prev >= rank || quiet || quietEPEL && epelAdvisory(v.VulnID) {
				continue
			}
			if prev, ok := highest(told, a.keys, v.VulnID); ok && prev >= rank {
				continue
			}
			for _, k := range a.keys {
				told[store.VulnAlertKey{AgentID: k, VulnID: v.VulnID}] = rank
			}
			fresh = append(fresh, f)
		}
	}
	return fresh, marks
}

// announceNewImageVulnerabilities runs after announceNewVulnerabilities, which
// also forgets what has long been gone.
func (s *Server) announceNewImageVulnerabilities(ctx context.Context) error {
	images, err := s.store.ListContainerImages(ctx, "")
	if err != nil || len(images) == 0 {
		return err
	}
	open, err := s.store.ListOpenImageVulnerabilities(ctx)
	if err != nil {
		return err
	}
	seen, err := s.store.ListImageVulnAlerts(ctx)
	if err != nil {
		return err
	}
	baselined, err := s.store.GetSetting(ctx, settingVulnAlertsImagesBaselined)
	if err != nil {
		return err
	}
	agents, err := s.fleetAgents(ctx)
	if err != nil {
		return err
	}
	hosts := map[string]string{}
	for _, a := range agents {
		hosts[a.AgentID] = a.Hostname
	}
	// An endpoint that left the fleet has no news in its images either.
	images = slices.DeleteFunc(images, func(im store.ContainerImage) bool { _, ok := hosts[im.AgentID]; return !ok })
	rows := make([]store.AgentVulnRow, 0, len(open))
	for _, v := range open {
		rows = append(rows, store.AgentVulnRow{VulnID: v.VulnID, CVEIDs: v.CVEIDs})
	}
	fresh, marks := newImageFindings(images, func(id string) string { return hosts[id] }, open, s.intelForRows(ctx, rows), seen)
	if len(marks) == 0 {
		return nil // none looked up yet
	}
	if err := s.store.RecordImageVulnAlerts(ctx, marks); err != nil {
		return err
	}
	if baselined == "" {
		return s.store.SetSetting(ctx, settingVulnAlertsImagesBaselined, "done", "system")
	}
	for _, ev := range vulnDigests(fresh, digestImages) {
		s.emitEvent(ev)
	}
	return nil
}
