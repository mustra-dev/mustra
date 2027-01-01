package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/server/osv"
	"github.com/mustra-dev/mustra/internal/server/rpmadv"
	"github.com/mustra-dev/mustra/internal/store"
)

// ecosystemForPlatform maps an agent's gopsutil-reported Platform to the
// OSV ecosystem vocabulary, for the distributions whose packages an endpoint
// is asked about by osvEcosystem. The rpm distributions and Wolfi are in
// distro_sources.go; anything in neither is recorded as not matched.
func ecosystemForPlatform(platform string) (string, bool) {
	switch strings.ToLower(platform) {
	case "ubuntu":
		return "Ubuntu", true
	case "debian":
		return "Debian", true
	case "alpine":
		return "Alpine", true
	default:
		return "", false
	}
}

// kernelBuildOnly reports a package built from the kernel's source that is
// not a kernel: headers, linux-libc-dev, bpftool and the like. The kernel
// source carries some ten thousand advisories (Debian's linux, 2026-10),
// all about the running kernel; attributing them to every host that has
// the kernel headers installed for building software would bury every
// real finding. The kernel image itself (linux-image-*, Alpine's linux-lts
// and siblings) is still scanned. Ubuntu builds more kernels, each from a
// source of its own (linux-hwe-6.11, linux-aws).
func kernelBuildOnly(app proto.InstalledApp) bool {
	switch src := app.Source; {
	case src == "linux" || strings.HasPrefix(src, "linux-signed"):
		return !strings.HasPrefix(app.Name, "linux-image-")
	case src == "linux-lts" || src == "linux-virt" || src == "linux-edge" || src == "linux-stable" || strings.HasPrefix(src, "linux-rpi"):
		return app.Name != src
	}
	return kernelPartRe.MatchString(app.Name) && kernelFlavourRe.MatchString(app.Source)
}

var (
	kernelPartRe = regexp.MustCompile(`^linux-(.+-)?(headers|modules|tools|buildinfo|lib-rust|source|doc)(-|$)`)
	// kernelFlavourRe leaves out what only starts like a kernel's source.
	kernelFlavourRe = regexp.MustCompile(`^linux-([0-9]|hwe|aws|azure|gcp|gke|ibm|intel|kvm|lowlatency|nvidia|oem|oracle|raspi|realtime|riscv|xilinx)`)
	// signedKernelRe is the source a signed kernel is built from: Debian's
	// linux-signed-amd64, Ubuntu's linux-signed and linux-signed-hwe-7.0.
	signedKernelRe = regexp.MustCompile(`^linux-signed(-.+?)??(-(amd64|arm64|i386))?$`)
	debKernelRe    = regexp.MustCompile(`^linux-image-(unsigned-)?([0-9]+\.[0-9].*)$`)
)

// debKernelsThatCount leaves one kernel of those a Debian or Ubuntu host has
// installed, as runningKernelOnly does for rpm: the one it runs, or the newest
// when that is not known. The package that only brings the current kernel along
// (linux-image-amd64) says nothing about either.
func debKernelsThatCount(apps []proto.InstalledApp, running string) []proto.InstalledApp {
	newest, runs, others := "", false, false
	for _, app := range apps {
		if m := debKernelRe.FindStringSubmatch(app.Name); m != nil {
			runs = runs || m[2] == running
			if newest == "" || debsec.Compare(app.Version, newest) > 0 {
				newest = app.Version
			}
		} else if running != "" && strings.Contains(app.Name, "-kernel-"+running) {
			others = true // Proxmox VE's, on a Debian that kept its own
		}
	}
	if newest == "" {
		return apps
	}
	return slices.DeleteFunc(slices.Clone(apps), func(app proto.InstalledApp) bool {
		if !strings.HasPrefix(app.Name, "linux-image-") {
			return false
		}
		m := debKernelRe.FindStringSubmatch(app.Name)
		switch {
		case m == nil:
			return true
		case runs:
			return m[2] != running
		}
		return others || app.Version != newest
	})
}

// osvEcosystem is the ecosystem a host's packages are queried under, with
// the host's release where OSV files advisories per release:
//   - Alpine, "Alpine:v3.22": a bare "Alpine" matches nothing at all.
//   - Ubuntu, "Ubuntu:25.10": a bare "Ubuntu" matches a package against
//     every release's ranges, so an advisory fixed in this release but
//     open in another still counted (ansible, 25.10: 763 advisories by
//     "Ubuntu", 460 by its own release).
//
// Debian's findings are already checked per release against Debian's own
// tracker.
func osvEcosystem(ecosystem, platformVersion string) string {
	parts := strings.SplitN(strings.TrimSpace(platformVersion), ".", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ecosystem
	}
	switch ecosystem {
	case "Alpine":
		return "Alpine:v" + parts[0] + "." + parts[1]
	case "Ubuntu":
		return "Ubuntu:" + parts[0] + "." + parts[1]
	}
	return ecosystem
}

func isUbuntu(ecosystem string) bool {
	return ecosystem == "Ubuntu" || strings.HasPrefix(ecosystem, "Ubuntu:")
}

// ubuntuSeverity is the severity an Ubuntu host's finding is graded by:
// Ubuntu's own priority, which weighs how the flaw bears on Ubuntu as
// shipped, rather than CVSS, which rates it in the abstract (ansible on
// 26.04: CVSS made it critical, while Ubuntu rated one advisory of 697
// high and none critical). Negligible grades as low; it is also set
// aside as not actionable, as Debian's verdicts are for Debian hosts.
// false when Ubuntu gave no priority, so CVSS stands.
func ubuntuSeverity(priority *string) (string, bool) {
	if priority == nil {
		return "", false
	}
	switch *priority {
	case "critical", "high", "medium", "low":
		return *priority, true
	case "negligible":
		return "low", true
	}
	return "", false
}

type pkgKey struct{ ecosystem, name, version string }

// scanSource is the package and version a vulnerability scan looks an
// installed package up by: its source package when the agent reported one
// (advisories are filed by source package: libssl3t64's are openssl's),
// else the package itself, as agents before Source was reported send. A signed
// kernel is the exception: its advisories are filed under what was signed.
func scanSource(app proto.InstalledApp) (string, string) {
	if app.Source != "" && app.SourceVersion != "" {
		if m := signedKernelRe.FindStringSubmatch(app.Source); m != nil {
			version := app.SourceVersion
			if !strings.Contains(version, "-") { // Debian's 6.1.196+1 signs 6.1.196-1
				version = strings.Replace(version, "+", "-", 1)
			}
			return "linux" + m[1], version
		}
		return app.Source, app.SourceVersion
	}
	return app.Name, app.Version
}

// debsecRefreshLoop keeps the Debian security tracker index current. Daily
// is the right cadence: Debian updates it continuously but a finding's
// status rarely flips within a day, and the payload is ~70 MB.
//
// Until it has been read once, a failed download is tried again within the
// hour: without it, what Debian has already fixed or dismissed shows as open.
func (s *Server) debsecRefreshLoop(ctx context.Context) {
	refresh := func() {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		if err := s.debsec.Refresh(rctx, nil); err != nil {
			s.logger.Warn("refreshing the Debian security tracker failed", "error", err)
			return
		}
		s.logger.Info("Debian security tracker refreshed", "packages", s.debsec.Len())
	}
	refresh()
	close(s.debsecTried)
	for {
		missing := s.debsec.Len() == 0
		wait := 24 * time.Hour
		if missing {
			wait = debsecRetry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
			refresh()
		}
		if missing && s.debsec.Len() > 0 {
			s.requestVulnScan()
		}
	}
}

// debsecRetry is a variable so tests need not wait for it.
var debsecRetry = time.Hour

// keptVerdict names one finding on one installed version.
type keptVerdict struct{ agentID, name, version, vulnID string }

// keptDebianVerdicts is why findings were set aside at the last scan, for a
// scan that has to do without Debian's tracker: it is held in memory only, so
// a restart while it cannot be reached would otherwise reopen, and announce,
// everything Debian has dealt with. nil when the tracker is there.
func (s *Server) keptDebianVerdicts(ctx context.Context) map[keptVerdict]string {
	if s.debsec.Len() > 0 {
		return nil
	}
	rows, err := s.store.ListSetAsideByDistribution(ctx)
	if err != nil {
		s.logger.Warn("reading the last scan's Debian verdicts failed", "error", err)
		return nil
	}
	kept := make(map[keptVerdict]string, len(rows))
	for _, r := range rows {
		kept[keptVerdict{r.AgentID, r.PackageName, r.PackageVersion, r.VulnID}] = r.SuppressedReason
	}
	return kept
}

// runVulnScan cross-references every agent's cached installed_apps sensor
// snapshot against OSV.dev and stores the results — the Risk & Compliance
// feature's actual data source. See internal/server/osv's doc comment and
// docs/ARCHITECTURE.md's Risk section for the overall design and its
// tradeoffs. Fleet-wide package+version pairs are deduplicated before
// querying OSV, so a library shared across every host only costs one
// lookup, not one per host.
func (s *Server) runVulnScan(ctx context.Context) error {
	rows, err := s.store.ListSensorDataForSensor(ctx, string(proto.SensorInstalledApps))
	if err != nil {
		return fmt.Errorf("list installed_apps sensor data: %w", err)
	}

	type agentPkgs struct {
		agentID string
		// The Debian release this host runs, so a finding can be checked
		// against what Debian says for *that* release rather than in
		// general. Empty for non-Debian hosts and for releases the
		// tracker doesn't cover.
		debRelease string
		// sbomOnly: only SBOM components were looked up for this host (its
		// OS packages are on a platform OSV does not cover), so no level
		// is stated for it.
		sbomOnly bool
		// source is where the host's own packages are looked up, unmatched
		// why they, or some, are not, and others the ones of vendors that
		// nothing covers.
		source            distroSource
		unmatched, others string
		packages          []distroPackage
	}
	var scannable []agentPkgs
	// Advisories are filed by source package, so OSV is asked once per
	// source package and version; each finding is then recorded against
	// every installed package built from it, by the name the package
	// manager uses, which is what a remediation patches.
	type owner struct {
		agentID, name, version, source string
		pkg                            *distroPackage // on an rpm or Wolfi host
	}
	pkgOwners := map[pkgKey][]owner{} // source package -> installed packages built from it
	seenKey := map[pkgKey]bool{}
	var uniqueQueries []osv.PackageQuery
	var feedKeys []pkgKey // answered by what the distributions publish themselves
	var feeds []string    // the ecosystems of those
	ask := func(k pkgKey) {
		if seenKey[k] {
			return
		}
		seenKey[k] = true
		if rpmadv.Has(k.ecosystem) {
			if feedKeys = append(feedKeys, k); !slices.Contains(feeds, k.ecosystem) {
				feeds = append(feeds, k.ecosystem)
			}
			return
		}
		uniqueQueries = append(uniqueQueries, osv.PackageQuery{Ecosystem: k.ecosystem, Name: k.name, Version: k.version})
	}
	// Each release in use is probed once for whether anything covers it.
	probes := map[int]string{} // position in uniqueQueries -> release asked about
	probed := map[string]bool{}
	probe := func(d distroSource) {
		if probed[d.release] {
			return
		}
		probed[d.release] = true
		for _, q := range d.probes() {
			probes[len(uniqueQueries)] = d.release
			uniqueQueries = append(uniqueQueries, q)
		}
	}
	running, arch := map[string]string{}, map[string]string{}
	if agents, err := s.store.ListAgents(ctx, s.staleAfter()); err == nil {
		for _, a := range agents {
			running[a.AgentID], arch[a.AgentID] = a.KernelVersion, a.Arch
		}
	}

	for _, row := range rows {
		if !linuxHost(row.OS) {
			continue
		}
		var apps []proto.InstalledApp
		if err := json.Unmarshal(row.Data, &apps); err != nil {
			s.logger.Warn("skipping unparsable installed_apps row for vuln scan", "agent_id", row.AgentID, "error", err)
			continue
		}
		source := distroSourceOf(row.Platform, row.PlatformVersion, arch[row.AgentID])
		probe(source)
		ecosystem, ok := ecosystemForPlatform(row.Platform)
		if !ok {
			ap := agentPkgs{agentID: row.AgentID, source: source}
			switch {
			case source.release == "" && source.epel == "":
			case source.rpm && !slices.ContainsFunc(apps, func(a proto.InstalledApp) bool { return a.Source != "" }):
				// Without epochs, openssl 1:3.0.7 would read as older than
				// every fix there ever was.
				ap.unmatched = "Its packages are not matched: that needs agent 1.13.0 or later on this distribution."
			default:
				if ap.packages, ap.unmatched, ap.others = distroPackages(source, apps); source.rpm {
					ap.packages = runningKernelOnly(ap.packages, running[row.AgentID])
				}
				for _, p := range ap.packages {
					for _, k := range p.keys(source) {
						pkgOwners[k] = append(pkgOwners[k], owner{agentID: row.AgentID, name: p.name, version: p.version, pkg: &p})
						ask(k)
					}
				}
			}
			scannable = append(scannable, ap)
			continue
		}
		ecosystem = osvEcosystem(ecosystem, row.PlatformVersion)
		release := ""
		if strings.EqualFold(row.Platform, "debian") || strings.EqualFold(row.Platform, "raspbian") {
			release = debsec.ReleaseForVersion(row.PlatformVersion)
		}
		scannable = append(scannable, agentPkgs{agentID: row.AgentID, debRelease: release, source: source})
		for _, app := range debKernelsThatCount(apps, running[row.AgentID]) {
			if app.Name == "" || app.Version == "" {
				continue
			}
			if kernelBuildOnly(app) {
				continue
			}
			src, srcVersion := scanSource(app)
			k := pkgKey{ecosystem: ecosystem, name: src, version: srcVersion}
			if ecosystem == "Debian" && strings.HasPrefix(app.Name, "linux-image-") {
				// All releases together have some 19,000 for any kernel, and
				// one that is not known has no verdicts to sort them by.
				if source.release == "" {
					continue
				}
				k.ecosystem = source.release
			}
			pkgOwners[k] = append(pkgOwners[k], owner{agentID: row.AgentID, name: app.Name, version: app.Version})
			ask(k)
		}
	}

	// Components the SBOM scan found inside installed software are looked
	// up under their own ecosystem (npm, PyPI, Maven, …; not Conda, which
	// OSV does not have), on every platform: a log4j-core jar is the same
	// jar on Windows. What the OS package manager installed is left out
	// (ListSBOMForVulnScan): its advisories are the distribution's, and
	// already come from the OS package above.
	osScanned := map[string]bool{}
	for _, ap := range scannable {
		osScanned[ap.agentID] = true
	}
	// Identities left behind when a library was removed or upgraded
	// everywhere are dropped here, on the scan's own schedule, rather than
	// on every report.
	if n, err := s.store.PruneSBOMComponents(ctx); err != nil {
		s.logger.Warn("pruning unused SBOM components failed", "error", err)
	} else if n > 0 {
		s.logger.Info("pruned unused SBOM components", "removed", n)
	}
	sbomRows, err := s.store.ListSBOMForVulnScan(ctx)
	if err != nil {
		// Going on would save every endpoint as having no such findings.
		return fmt.Errorf("list SBOM components: %w", err)
	}
	sbomAgents := 0
	// Every endpoint that has reported an SBOM is rescanned, matches or
	// not, so a library that was removed takes its findings with it.
	if scans, err := s.store.ListSBOMScans(ctx); err == nil {
		for _, sc := range scans {
			if !osScanned[sc.AgentID] {
				osScanned[sc.AgentID] = true
				scannable = append(scannable, agentPkgs{agentID: sc.AgentID, sbomOnly: true})
				sbomAgents++
			}
		}
	}
	for _, c := range sbomRows {
		if !proto.SBOMOSVEcosystem(c.Ecosystem) || c.Version == "" {
			continue
		}
		if !osScanned[c.AgentID] {
			osScanned[c.AgentID] = true
			scannable = append(scannable, agentPkgs{agentID: c.AgentID, sbomOnly: true})
			sbomAgents++
		}
		k := pkgKey{ecosystem: c.Ecosystem, name: c.Name, version: c.Version}
		pkgOwners[k] = append(pkgOwners[k], owner{agentID: c.AgentID, name: c.Name, version: c.Version, source: vulnSourceSBOM})
		ask(k)
	}

	// What is inside container images is looked up in the same pass, by the
	// image's own distribution and release, and recorded with the image: it
	// never counts as the endpoint's (container_images.go).
	contents, err := s.store.ListImageContents(ctx, nil)
	if err != nil {
		s.logger.Warn("listing container image contents for the vuln scan failed", "error", err)
	}
	lookups := make([]imageLookup, 0, len(contents))
	for _, c := range contents {
		l := lookupImage(c)
		lookups = append(lookups, l)
		probe(l.source)
		for _, p := range l.packages {
			ask(p.key)
		}
	}

	if len(scannable) == 0 && len(contents) == 0 {
		s.logger.Info("vuln scan: no agents with usable installed_apps or SBOM data yet (needs a Linux host that's published the installed_apps sensor, or an SBOM scan)")
		return nil
	}

	s.logger.Info("vuln scan starting", "agents", len(scannable), "sbom_only_agents", sbomAgents, "container_images", len(contents), "unique_packages", len(uniqueQueries))

	matchResults, modified, err := osv.QueryBatchModified(ctx, uniqueQueries)
	if err != nil {
		return fmt.Errorf("osv querybatch: %w", err)
	}

	// pkgName and pkgVersion are the installed package; srcName and
	// srcVersion the source package Debian's tracker is keyed by.
	type match struct {
		pkgName, pkgVersion, srcName, srcVersion, vulnID, ecosystem, source string
		pkg                                                                 *distroPackage
	}
	agentMatches := map[string][]match{}
	allVulnIDs := map[string]bool{}
	idsByKey := map[pkgKey][]string{}
	ubuntuIDs := map[string]bool{} // found on an Ubuntu host or image, so graded by Ubuntu's priority
	covered := map[string]bool{}
	hostVulnIDs := map[string]bool{}
	probeFindings := map[string]int{}
	matched := func(k pkgKey, ids []string) {
		if len(ids) == 0 {
			return
		}
		slices.Sort(ids) // so that oncePerFlaw keeps the same one every time
		idsByKey[k] = ids
		for _, vulnID := range ids {
			allVulnIDs[vulnID] = true
			if isUbuntu(k.ecosystem) {
				ubuntuIDs[vulnID] = true
			}
		}
		for _, o := range pkgOwners[k] {
			for _, vulnID := range ids {
				agentMatches[o.agentID] = append(agentMatches[o.agentID], match{pkgName: o.name, pkgVersion: o.version,
					srcName: k.name, srcVersion: k.version, vulnID: vulnID, ecosystem: k.ecosystem, source: o.source, pkg: o.pkg})
			}
		}
	}
	for i, q := range uniqueQueries {
		if release, ok := probes[i]; ok {
			probeFindings[release] += len(matchResults[i])
			covered[release] = probeFindings[release] >= coveredReleaseFindings
			continue
		}
		matched(pkgKey{ecosystem: q.Ecosystem, name: q.Name, version: q.Version}, matchResults[i])
	}
	s.refreshFeeds(ctx, feeds)
	for _, e := range feeds {
		covered[e] = s.rpmAdvisories.Loaded(e)
	}
	feedIDs, feedDetails := s.feedFindings(feedKeys)
	for _, k := range feedKeys {
		matched(k, feedIDs[k])
	}

	idList := make([]string, 0, len(allVulnIDs))
	for id := range allVulnIDs {
		if _, ok := feedDetails[id]; !ok {
			idList = append(idList, id)
		}
	}
	cached, err := s.vulnDetails(ctx, idList, ubuntuIDs, modified)
	if err != nil {
		return err
	}
	if len(feedDetails) > 0 {
		details := slices.Collect(maps.Values(feedDetails))
		s.rateByCVEs(ctx, details)
		if err := s.store.UpsertVulnDetails(ctx, details); err != nil {
			s.logger.Warn("storing the distributions' advisories failed", "error", err)
		}
		for _, d := range details {
			cached[d.VulnID] = d
		}
	}

	// Red Hat's main advisories also match a package that its extended-support
	// stream has fixed, under a lower version.
	needs := map[pkgKey]string{} // -> the major version
	rhel := func(d distroSource, k pkgKey) {
		if d.rhel != "" && len(idsByKey[k]) > 0 {
			needs[k] = d.rhel
		}
	}
	for _, ap := range scannable {
		for _, m := range agentMatches[ap.agentID] {
			if m.pkg != nil {
				rhel(ap.source, pkgKey{m.ecosystem, m.srcName, m.srcVersion})
			}
		}
	}
	for _, l := range lookups {
		for _, p := range l.packages {
			if p.pkg != nil {
				rhel(l.source, p.key)
			}
		}
	}
	streams, err := rhelStreamFixes(ctx, needs, func(ids []string) map[string]store.VulnDetail {
		d, err := s.vulnDetails(ctx, ids, nil, nil)
		if err != nil {
			s.logger.Warn("details of Red Hat's extended-support advisories", "error", err)
		}
		return d
	})
	if err != nil {
		s.logger.Warn("Red Hat's extended-support streams could not be looked up; what they fixed shows as open until the next scan", "error", err)
	}

	// Replace every scanned agent's vulnerability set, including agents
	// with zero current matches — that's what actually clears a fixed
	// vulnerability instead of it lingering from a stale scan.
	suppressed := 0
	kept := s.keptDebianVerdicts(ctx)
	for _, ap := range scannable {
		matches := agentMatches[ap.agentID]
		vulnRows := make([]store.AgentVulnerability, 0, len(matches))
		seenRow := map[[3]string]bool{}
		for _, m := range matches {
			if m.source == vulnSourceSBOM {
				// A library inside an application: neither Debian's nor
				// Ubuntu's verdicts are about it.
				vulnRows = append(vulnRows, store.AgentVulnerability{
					AgentID: ap.agentID, PackageName: m.pkgName, PackageVersion: m.pkgVersion,
					VulnID: m.vulnID, Severity: cached[m.vulnID].Severity, Source: vulnSourceSBOM, Ecosystem: m.ecosystem,
					FixedVersion: componentFix(cached[m.vulnID], m.ecosystem, m.pkgName, m.pkgVersion),
				})
				continue
			}
			if m.pkg != nil {
				key := pkgKey{m.ecosystem, m.srcName, m.srcVersion}
				fixed, ok := m.pkg.appliesTo(cached[m.vulnID], key)
				// The same advisory is found under several repositories.
				at := [3]string{m.pkgName, m.pkgVersion, oncePerFlaw(m.vulnID, cached[m.vulnID])}
				if !ok || seenRow[at] || !coveredKey(covered, ap.source, key) {
					continue
				}
				seenRow[at] = true
				row := store.AgentVulnerability{AgentID: ap.agentID, PackageName: m.pkgName, PackageVersion: m.pkgVersion, VulnID: m.vulnID,
					Severity: cached[m.vulnID].Severity, FixedVersion: fixed, SuppressedReason: streams.reason(key, cached[m.vulnID])}
				if row.Suppressed = row.SuppressedReason != ""; row.Suppressed {
					suppressed++
				}
				vulnRows = append(vulnRows, row)
				continue
			}
			row := store.AgentVulnerability{AgentID: ap.agentID, PackageName: m.pkgName, PackageVersion: m.pkgVersion, VulnID: m.vulnID,
				FixedVersion: osFix(cached[m.vulnID], ap.source.release, m.srcName, m.srcVersion)}
			row.Severity, row.SuppressedReason = s.gradeOSFinding(cached[m.vulnID], m.vulnID, m.ecosystem, m.srcName, m.srcVersion, ap.debRelease)
			if row.SuppressedReason == "" && ap.debRelease != "" {
				row.SuppressedReason = kept[keptVerdict{ap.agentID, m.pkgName, m.pkgVersion, m.vulnID}]
			}
			if row.Suppressed = row.SuppressedReason != ""; row.Suppressed {
				suppressed++
			}
			vulnRows = append(vulnRows, row)
		}
		for _, vr := range vulnRows {
			hostVulnIDs[vr.VulnID] = true
		}
		if err := s.store.ReplaceAgentVulnerabilities(ctx, ap.agentID, vulnRows); err != nil {
			s.logger.Warn("replace agent vulnerabilities failed", "agent_id", ap.agentID, "error", err)
		}
		if ap.sbomOnly {
			continue
		}
		// The scan itself is a fact worth keeping: a host with no rows is
		// either clean or never looked at, and the level view must tell
		// those apart.
		// Counted by vulnerability, not by row: one openssl advisory is one
		// finding on this host, however many of its packages are installed.
		st := store.VulnScanStatus{AgentID: ap.agentID, Unmatched: ap.unmatched, OtherVendors: ap.others, EPELUnmatched: epelUnmatched(ap.packages, covered)}
		if rpmadv.Has(ap.source.release) && ap.packages == nil && ap.unmatched != "" {
			// Its agent is too old, so its advisories were not asked for.
		} else if !covered[ap.source.release] {
			st.Unmatched = strings.TrimSpace(uncoveredReason(ap.source) + " " + ap.unmatched)
		} else if line := s.unknownKernelLine(ap.source, ap.packages); line != "" {
			st.Unmatched = strings.TrimSpace(st.Unmatched + " " + line)
		}
		if note := s.feedNotes(ap.source, ap.packages); note != "" {
			st.Unmatched = strings.TrimSpace(st.Unmatched + " " + note)
		}
		rank := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
		found, actionable := map[string]bool{}, map[string]bool{}
		for _, vr := range vulnRows {
			found[vr.VulnID] = true
			if vr.Suppressed {
				continue
			}
			actionable[vr.VulnID] = true
			if rank[vr.Severity] > rank[st.WorstSeverity] {
				st.WorstSeverity = vr.Severity
			}
		}
		st.Findings, st.Actionable = len(found), len(actionable)
		if err := s.store.RecordVulnScanStatus(ctx, st); err != nil {
			s.logger.Warn("record vuln scan status failed", "agent_id", ap.agentID, "error", err)
		}
	}

	s.recordImageFindings(ctx, lookups, idsByKey, covered, cached, streams)

	if err := s.store.SetLastVulnScan(ctx, time.Now()); err != nil {
		s.logger.Warn("set last vuln scan time failed", "error", err)
	}
	s.logger.Info("vuln scan complete", "agents_scanned", len(scannable),
		"unique_vulnerabilities", len(allVulnIDs), "suppressed_by_distribution", suppressed,
		"debian_index_packages", s.debsec.Len())
	if err := s.announceNewVulnerabilities(ctx); err != nil {
		s.logger.Warn("could not announce new vulnerabilities", "error", err)
	}
	if err := s.announceNewImageVulnerabilities(ctx); err != nil {
		s.logger.Warn("could not announce new vulnerabilities in container images", "error", err)
	}
	s.emitCompleted("vuln_scan", "Vulnerability scan finished", "succeeded", "info",
		fmt.Sprintf("%d endpoints scanned, %d distinct vulnerabilities.", len(scannable), len(hostVulnIDs)), "fleet", "/risk",
		map[string]any{"endpoints": len(scannable), "vulnerabilities": len(hostVulnIDs)})
	return nil
}

var bareCVERe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]+$`)

// linuxHost reports an endpoint whose packages are a Linux distribution's.
func linuxHost(os string) bool { return os == "" || os == "linux" }

// coveredKey reports whether the advisories a package was looked up in are
// there. EPEL's are apart from the distribution's.
func coveredKey(covered map[string]bool, d distroSource, key pkgKey) bool {
	if rpmadv.Has(key.ecosystem) {
		return covered[key.ecosystem]
	}
	return covered[d.release]
}

// uncoveredReason says why nothing of a release's packages was matched.
func uncoveredReason(d distroSource) string {
	switch {
	case rpmadv.Has(d.release):
		return "Its packages are not matched yet: the advisories for " + ecosystemLabel(d.release) + " have not been fetched so far. The first time can take some minutes."
	case d.centos:
		return "Its packages are not matched: CentOS publishes no security advisories."
	}
	return "Its packages are not matched: the vulnerability sources do not cover its distribution or release."
}

// vulnDetails returns what is known of each vulnerability, fetching what is
// not cached, or has changed since. ubuntu are the ones that need Ubuntu's
// priority; modified is when OSV last changed each, where that is known.
func (s *Server) vulnDetails(ctx context.Context, ids []string, ubuntu map[string]bool, modified map[string]time.Time) (map[string]store.VulnDetail, error) {
	cached, err := s.store.GetCachedVulnDetails(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("get cached vuln details: %w", err)
	}
	var missing, changed []string
	for _, id := range ids {
		// A detail cached before Ubuntu's priority was recorded is fetched
		// again when an Ubuntu host needs it, and one with no summary (a
		// Debian record cached before the summary fell back to its
		// details) is fetched again to fill it in.
		if d, ok := cached[id]; !ok || (ubuntu[id] && d.UbuntuPriority == nil) || d.Summary == "" {
			missing = append(missing, id)
		} else if modified[id].After(d.FetchedAt) || d.OldFixes() {
			changed = append(changed, id)
		}
	}
	// The ones read longest ago first, so that each gets its turn. One that
	// cannot be fetched now keeps what is cached.
	slices.SortFunc(changed, func(a, b string) int { return cached[a].FetchedAt.Compare(cached[b].FetchedAt) })
	missing = append(missing, changed[:min(len(changed), maxChangedDetails)]...)
	if len(missing) > 0 {
		s.logger.Info("vuln scan: fetching details of new and changed vulnerabilities", "count", len(missing), "changed", len(changed))
		fetched := s.fetchVulnDetails(ctx, missing)
		incomplete := s.rateByCVEs(ctx, fetched)
		if err := s.store.UpsertVulnDetails(ctx, slices.DeleteFunc(slices.Clone(fetched), func(d store.VulnDetail) bool { return incomplete[d.VulnID] })); err != nil {
			s.logger.Warn("upsert vuln details failed", "error", err)
		}
		for _, d := range fetched {
			cached[d.VulnID] = d
		}
	}
	return cached, nil
}

// maxChangedDetails bounds how many changed records one scan reads again; the
// next scans read the rest. OSV can touch thousands of records in one day.
const maxChangedDetails = 2000

// maxCVERatings bounds how many CVEs one round looks up to rate advisories;
// the rest are rated by the next scans.
const maxCVERatings = 5000

const ubuntuCVE = "UBUNTU-"

// rateByCVEs completes advisories that state no severity (SUSE's, some of
// Wolfi's) or have no text (Wolfi's) from the CVEs they fix: the worst one's
// severity. It returns the advisories it could not complete this time.
func (s *Server) rateByCVEs(ctx context.Context, details []store.VulnDetail) map[string]bool {
	need := func(d store.VulnDetail) bool {
		return osv.DistributionAdvisory(d.VulnID) && len(d.CVEIDs) > 0 && (d.Severity == "" || d.Summary == "")
	}
	seen := map[string]bool{}
	var cves []string
	for _, d := range details {
		if need(d) {
			for _, cve := range d.CVEIDs {
				if !seen[cve] {
					seen[cve] = true
					cves = append(cves, cve)
				}
			}
		}
	}
	known, err := s.store.GetCachedVulnDetails(ctx, cves)
	if err != nil {
		s.logger.Warn("reading cached CVE ratings failed", "error", err)
		known = map[string]store.VulnDetail{}
	}
	missing := slices.DeleteFunc(cves, func(cve string) bool { _, ok := known[cve]; return ok })
	fetched := s.fetchVulnDetails(ctx, missing[:min(len(missing), maxCVERatings)])
	// OSV has no record of a CVE it cannot tie to source code, and some give a
	// rating only by CVSS 4. Ubuntu's records have what NVD and the CVE's
	// issuer say.
	var unrated []string
	for _, d := range fetched {
		if d.Severity == "" {
			unrated = append(unrated, ubuntuCVE+d.VulnID)
		}
	}
	rated := map[string]store.VulnDetail{}
	for _, d := range s.fetchVulnDetails(ctx, unrated) {
		rated[strings.TrimPrefix(d.VulnID, ubuntuCVE)] = d
	}
	for i := range fetched {
		if r, ok := rated[fetched[i].VulnID]; ok {
			fetched[i].Severity, fetched[i].CVSSScore = r.Severity, r.CVSSScore
			fetched[i].Summary = cmp.Or(fetched[i].Summary, r.Summary)
		}
	}
	if err := s.store.UpsertVulnDetails(ctx, fetched); err != nil {
		s.logger.Warn("storing CVE ratings failed", "error", err)
	}
	for _, d := range fetched {
		known[d.VulnID] = d
	}
	incomplete := map[string]bool{}
	for i := range details {
		d := &details[i]
		if !need(*d) {
			continue
		}
		rate := d.Severity == ""
		for _, cve := range d.CVEIDs {
			c, ok := known[cve]
			if !ok {
				incomplete[d.VulnID] = true
				continue
			}
			if rate && c.Severity != "" && (d.Severity == "" || imageSeverityRank[c.Severity] < imageSeverityRank[d.Severity]) {
				d.Severity, d.CVSSScore = c.Severity, c.CVSSScore
			}
			if d.Summary == "" {
				d.Summary = c.Summary
			}
		}
		if d.Summary == "" {
			d.Summary = "See " + d.CVEIDs[0]
		}
	}
	return incomplete
}

// gradeOSFinding is the severity of a finding on a distribution package and,
// when the distribution says that nothing needs doing about it, why.
//
// Debian backports security fixes without changing the upstream version, so
// OSV keeps matching CVEs that an installed package already has the fix for.
// Debian is asked about each and its own judgement recorded: a finding it says
// is fixed, or declined to issue an advisory for, is noise that would
// otherwise bury the ones that matter.
func (s *Server) gradeOSFinding(d store.VulnDetail, vulnID, ecosystem, source, sourceVersion, debRelease string) (severity, suppressed string) {
	severity = d.Severity
	var verdict debsec.Verdict
	if debRelease != "" {
		for _, cve := range d.CVEIDs {
			v := s.debsec.Lookup(source, debsec.NormalizeCVE(cve), debRelease, sourceVersion)
			if !v.Known {
				continue
			}
			// An advisory covers several CVEs, and one that is still open
			// keeps it open whatever Debian says about the others.
			if !verdict.Known || v.Actionable() {
				verdict = v
			}
			if v.Actionable() {
				break
			}
		}
		// OSV reports Debian findings as DEBIAN-CVE-…; the tracker keys them
		// bare, so the ID needs normalizing before it will ever match.
		if !verdict.Known {
			verdict = s.debsec.Lookup(source, debsec.NormalizeCVE(vulnID), debRelease, sourceVersion)
		}
	}
	if verdict.Known && !verdict.Actionable() {
		suppressed = verdict.Suppressed()
	}
	if isUbuntu(ecosystem) {
		if sev, ok := ubuntuSeverity(d.UbuntuPriority); ok {
			severity = sev
		}
		if d.UbuntuPriority != nil && *d.UbuntuPriority == "negligible" {
			suppressed = "Ubuntu: negligible priority"
		}
	}
	return severity, suppressed
}

// vulnSourceSBOM labels a finding on a component the SBOM scan found,
// rather than on an installed OS package.
const vulnSourceSBOM = "sbom"

// fetchVulnDetails fetches OSV details for each ID with bounded
// concurrency (a large fleet's first scan can turn up a few hundred
// distinct vulnerabilities across all its packages).
func (s *Server) fetchVulnDetails(ctx context.Context, ids []string) []store.VulnDetail {
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	var out []store.VulnDetail
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			d, err := osv.GetDetails(ctx, id)
			if errors.Is(err, osv.ErrNotFound) && bareCVERe.MatchString(id) {
				// A CVE that only an advisory names. Asking again would not
				// bring a record.
				d, err = &osv.Detail{ID: id, CVEIDs: []string{id}}, nil
			}
			if errors.Is(err, osv.ErrNotFound) && strings.HasPrefix(id, ubuntuCVE) {
				return
			}
			if err != nil {
				s.logger.Warn("fetch osv vuln details failed", "vuln_id", id, "error", err)
				return
			}
			mu.Lock()
			priority := d.UbuntuPriority
			affected := make([]store.VulnAffected, 0, len(d.Affected))
			for _, a := range d.Affected {
				affected = append(affected, store.VulnAffected(a))
			}
			out = append(out, store.VulnDetail{VulnID: d.ID, Severity: d.Severity, CVSSScore: d.CVSSScore, Summary: d.Summary,
				CVEIDs: d.CVEIDs, UbuntuPriority: &priority, Affected: affected})
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	return out
}

const vulnScanEvery = 6 * time.Hour

// vulnScanRetry is how soon a scan that failed is repeated; a variable so
// tests need not wait for it.
var vulnScanRetry = 15 * time.Minute

// vulnScanLoop runs the vulnerability scan on startup and every 6 hours
// after — OS package vulnerability data doesn't change fast enough to
// need anything more frequent, and OSV is a shared public service not
// worth hammering. handleRiskScanNow (risk_api.go) covers "I just want an
// answer right now" instead of waiting for the next tick.
//
// The first scan waits for Debian's tracker, whose download starts at the
// same time: graded without it, everything Debian has already dealt with
// would be open, and announced as new, until the next scan.
func (s *Server) vulnScanLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-s.debsecTried:
	}
	// The first at once. One that failed is repeated soon: the source or the
	// database is mostly back within minutes.
	timer := time.NewTimer(0)
	defer timer.Stop()
	scan := func() error {
		err := s.runVulnScan(ctx)
		next := vulnScanEvery
		if err != nil {
			next = vulnScanRetry
		}
		timer.Reset(next)
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := scan(); err != nil {
				s.logger.Warn("vuln scan failed", "error", err)
			}
		case <-s.vulnKick:
			// A remediation just changed some endpoint's software. Wait for
			// the rest of the run to report, so a deployment to twenty
			// endpoints costs one scan, not twenty.
			select {
			case <-ctx.Done():
				return
			case <-time.After(vulnRescanSettle):
			}
			select {
			case <-s.vulnKick:
			default:
			}
			if err := scan(); err != nil {
				s.logger.Warn("vuln scan after remediation failed", "error", err)
			} else {
				s.logger.Info("vuln scan after remediation finished")
			}
		}
	}
}
