package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/rpmadv"
	"github.com/mustra-dev/mustra/internal/server/rpmver"
	"github.com/mustra-dev/mustra/internal/store"
	"github.com/mustra-dev/mustra/internal/version"
)

// SBOM exports: one endpoint, a container image, a computer group or the fleet, as
// CycloneDX 1.5 JSON or SPDX 2.3 JSON. Both carry the components the SBOM
// scan found and, unless asked not to, the endpoint's installed OS
// packages from the installed_apps sensor, so the document describes
// everything on the machine rather than only what is inside applications.
// A CycloneDX export also carries the open vulnerability findings on its
// components.

// sbomExportMaxRows keeps an export of a large fleet from being built in
// memory; past it, the caller is asked to export a group.
const sbomExportMaxRows = 500_000

// sbomExportEndpoint is one endpoint's part of an export.
type sbomExportEndpoint struct {
	Agent      store.AgentRecord
	Components []store.SBOMComponentRow
	OSPackages []proto.InstalledApp
	Vulns      []store.AgentVulnRow
	// Notes say what may be missing from an endpoint's part.
	Notes []string
	// Image is set when this is a container image's instead. Agent then only
	// holds the image's distribution, and Vulns also those of OSPackages,
	// which have no Ecosystem.
	Image *containerImageRow
}

func sbomFormatOK(f string) bool { return f == "cyclonedx" || f == "spdx" }

// GET /api/agents/{id}/sbom/export?format=cyclonedx|spdx&os_packages=false
func (s *Server) handleAgentSBOMExport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	format := r.URL.Query().Get("format")
	if !sbomFormatOK(format) {
		http.Error(w, `format must be "cyclonedx" or "spdx"`, http.StatusBadRequest)
		return
	}
	agent, err := s.sbomAgent(ctx, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if agent == nil {
		http.Error(w, "no endpoint with that id is in inventory", http.StatusNotFound)
		return
	}
	eps, err := s.sbomExportData(ctx, []store.AgentRecord{*agent}, r.URL.Query().Get("os_packages") != "false")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeSBOMExport(ctx, w, format, agent.Hostname, eps, false)
}

// GET /api/sbom/export?format=cyclonedx|spdx&group_id=&os_packages=false
func (s *Server) handleSBOMExport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	format := r.URL.Query().Get("format")
	if !sbomFormatOK(format) {
		http.Error(w, `format must be "cyclonedx" or "spdx"`, http.StatusBadRequest)
		return
	}
	targets, err := s.sbomTargets(ctx, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	n, err := s.store.CountSBOMPlaces(ctx, targets)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if n > sbomExportMaxRows {
		http.Error(w, fmt.Sprintf("%d components is more than one export builds (%d); export a computer group instead", n, sbomExportMaxRows),
			http.StatusRequestEntityTooLarge)
		return
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	scans, err := s.store.ListSBOMScans(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	scanned := map[string]bool{}
	for _, sc := range scans {
		scanned[sc.AgentID] = true
	}
	in := map[string]bool{}
	for _, id := range targets {
		in[id] = true
	}
	// Endpoints that have reported an SBOM: one that has not would appear
	// as an empty device, which reads as "nothing installed".
	var chosen []store.AgentRecord
	for _, a := range agents {
		if scanned[a.AgentID] && (targets == nil || in[a.AgentID]) {
			chosen = append(chosen, a)
		}
	}
	name := "fleet"
	if gid := r.URL.Query().Get("group_id"); gid != "" {
		name = "group"
		if groups, err := s.store.ListComputerGroups(ctx); err == nil {
			for _, g := range groups {
				if g.ID == gid {
					name = g.Name
				}
			}
		}
	}
	eps, err := s.sbomExportData(ctx, chosen, r.URL.Query().Get("os_packages") != "false")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeSBOMExport(ctx, w, format, name, eps, true)
}

// GET /api/containers/images/{id}/sbom/export?format=cyclonedx|spdx&os_packages=false
func (s *Server) handleContainerImageSBOMExport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	format := r.URL.Query().Get("format")
	if !sbomFormatOK(format) {
		http.Error(w, `format must be "cyclonedx" or "spdx"`, http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "the image id must be a number", http.StatusBadRequest)
		return
	}
	image, err := s.containerImage(ctx, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if image == nil {
		http.Error(w, "no endpoint runs that image any more", http.StatusNotFound)
		return
	}
	contents, err := s.store.ListImageContents(ctx, []int64{image.contentID})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(contents) == 0 {
		http.Error(w, "no endpoint runs that image any more", http.StatusNotFound)
		return
	}
	found, err := s.store.ListImageVulnerabilities(ctx, image.contentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	name := image.ImageID
	if len(image.Names) > 0 {
		name = image.Names[0]
	}
	s.writeSBOMExport(ctx, w, format, name, []sbomExportEndpoint{imageSBOMExport(image, contents[0], found, r.URL.Query().Get("os_packages") != "false")}, false)
}

func imageSBOMExport(image *containerImageRow, c store.ContainerImageContent, found []store.ImageVulnerability, withOS bool) sbomExportEndpoint {
	ep := sbomExportEndpoint{Image: image, Agent: store.AgentRecord{OS: "linux", Platform: c.OSID, PlatformVersion: c.OSVersion}}
	// A component found in several places is listed once, with all of them.
	ids := map[[3]string]int64{}
	for _, comp := range c.Components {
		key := [3]string{comp.Ecosystem, comp.Name, comp.Version}
		id, ok := ids[key]
		if !ok {
			id = int64(len(ids) + 1)
			ids[key] = id
		}
		ep.Components = append(ep.Components, store.SBOMComponentRow{ComponentID: id, Ecosystem: comp.Ecosystem, Name: comp.Name, Version: comp.Version,
			PURL: componentPURL(comp.Ecosystem, comp.Name, comp.Version), Path: comp.Path, Kind: comp.Kind})
	}
	if withOS {
		for _, p := range c.Packages {
			ep.OSPackages = append(ep.OSPackages, proto.InstalledApp{Name: p.Name, Version: p.Version, Publisher: p.Vendor})
		}
	}
	for _, v := range found {
		if !v.Suppressed {
			ep.Vulns = append(ep.Vulns, store.AgentVulnRow{Ecosystem: v.Ecosystem, PackageName: v.PackageName, PackageVersion: v.PackageVersion, VulnID: v.VulnID, Severity: v.Severity})
		}
	}
	return ep
}

func (s *Server) sbomExportData(ctx context.Context, agents []store.AgentRecord, withOS bool) ([]sbomExportEndpoint, error) {
	ids := make([]string, 0, len(agents))
	for _, a := range agents {
		ids = append(ids, a.AgentID)
	}
	rows, err := s.store.ListSBOMForAgents(ctx, ids)
	if err != nil {
		return nil, err
	}
	byAgent := map[string][]store.SBOMComponentRow{}
	for _, r := range rows {
		byAgent[r.AgentID] = append(byAgent[r.AgentID], r)
	}
	osApps := map[string][]proto.InstalledApp{}
	if withOS {
		data, err := s.store.ListSensorDataForSensor(ctx, string(proto.SensorInstalledApps))
		if err != nil {
			return nil, err
		}
		for _, d := range data {
			var apps []proto.InstalledApp
			if json.Unmarshal(d.Data, &apps) == nil {
				osApps[d.AgentID] = apps
			}
		}
	}
	vulnsByAgent := map[string][]store.AgentVulnRow{}
	// Without the findings the document would say there are none.
	vulns, err := s.store.ListSBOMFindings(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range vulns {
		vulnsByAgent[v.AgentID] = append(vulnsByAgent[v.AgentID], v)
	}
	scans, err := s.store.ListSBOMScans(ctx)
	if err != nil {
		return nil, err
	}
	scanOf := map[string]store.SBOMScan{}
	for _, sc := range scans {
		scanOf[sc.AgentID] = sc
	}
	out := make([]sbomExportEndpoint, 0, len(agents))
	for _, a := range agents {
		ep := sbomExportEndpoint{Agent: a, Components: byAgent[a.AgentID], OSPackages: osApps[a.AgentID], Vulns: vulnsByAgent[a.AgentID]}
		// Whoever reads the document takes what it does not list as not there.
		if sc, ok := scanOf[a.AgentID]; !ok {
			ep.Notes = append(ep.Notes, "This endpoint has not reported a component scan, so the libraries inside its applications are not listed.")
		} else if sc.Truncated {
			ep.Notes = append(ep.Notes, "The component scan stopped early ("+cmp.Or(sc.TruncatedReason, "a limit was reached")+"), so components may be missing.")
		}
		out = append(out, ep)
	}
	return out, nil
}

var exportFileUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Server) writeSBOMExport(ctx context.Context, w http.ResponseWriter, format, name string, eps []sbomExportEndpoint, fleet bool) {
	now := time.Now().UTC().Truncate(time.Second)
	file := exportFileUnsafe.ReplaceAllString(name, "-")
	if file == "" || file == "-" {
		file = "sbom"
	}
	file += "-" + now.Format("20060102")
	w.Header().Set("Content-Type", "application/json")
	if format == "spdx" {
		ns, _ := s.agentPublicURLOrEmpty(ctx)
		doc := buildSPDX(name, eps, now, ns)
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+`.spdx.json"`)
		_ = json.NewEncoder(w).Encode(doc)
		return
	}
	doc := buildCycloneDX(name, eps, now, fleet)
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`.cdx.json"`)
	_ = json.NewEncoder(w).Encode(doc)
}

// ---- package URLs for OS packages -----------------------------------------

// osPackagePURL names an installed OS package as a purl where its package
// manager has a purl type: Debian-family dpkg, RPM-family, Alpine apk.
func osPackagePURL(a store.AgentRecord, app proto.InstalledApp) string {
	if app.Name == "" || app.Version == "" {
		return ""
	}
	p := strings.ToLower(a.Platform)
	var typ, ns string
	switch p {
	case "debian", "ubuntu", "raspbian", "linuxmint", "pop", "kali":
		typ, ns = "deb", p
	case "alpine", "wolfi", "chainguard":
		typ, ns = "apk", p
	case "rhel": // how an image names it
		typ, ns = "rpm", "redhat"
	case "fedora", "redhat", "centos", "rocky", "almalinux", "oracle", "ol", "amazon", "amzn", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "suse":
		typ, ns = "rpm", p
	default:
		return ""
	}
	var q []string
	if a.PlatformVersion != "" {
		q = append(q, "distro="+purlEscape(p+"-"+a.PlatformVersion))
	}
	version := app.Version
	if typ == "rpm" {
		// An rpm's epoch is a qualifier, not part of the version.
		epoch, v, release := rpmver.Split(version)
		if version = v; release != "" {
			version += "-" + release
		}
		if app.Epoch != "" {
			epoch = app.Epoch
		}
		if epoch != "" && epoch != "0" {
			q = append(q, "epoch="+purlEscape(epoch))
		}
	}
	out := "pkg:" + typ + "/" + ns + "/" + purlEscape(app.Name) + "@" + purlEscape(version)
	if len(q) > 0 {
		out += "?" + strings.Join(q, "&")
	}
	return out
}

var purlTypes = map[string]string{"npm": "npm", "PyPI": "pypi", "Maven": "maven", "Go": "golang", "NuGet": "nuget", "RubyGems": "gem",
	"Packagist": "composer", "crates.io": "cargo", "Conda": "conda"}

// componentPURL names a component of an image, for which endpoints leave the
// purl out of their report.
func componentPURL(ecosystem, name, version string) string {
	typ := purlTypes[ecosystem]
	if typ == "" || name == "" || version == "" {
		return ""
	}
	if ecosystem == proto.SBOMEcosystemMaven {
		name = strings.Replace(name, ":", "/", 1)
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = purlEscape(parts[i])
	}
	return "pkg:" + typ + "/" + strings.Join(parts, "/") + "@" + purlEscape(version)
}

func purlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(".-_~", r):
			b.WriteRune(r)
		default:
			for _, c := range []byte(string(r)) {
				fmt.Fprintf(&b, "%%%02X", c)
			}
		}
	}
	return b.String()
}

// mavenParts splits "group:artifact".
func mavenParts(c store.SBOMComponentRow) (group, name string) {
	if c.Ecosystem == proto.SBOMEcosystemMaven {
		if g, a, ok := strings.Cut(c.Name, ":"); ok {
			return g, a
		}
	}
	return "", c.Name
}

// ---- CycloneDX 1.5 ---------------------------------------------------------

type cdxDoc struct {
	BOMFormat       string             `json:"bomFormat"`
	SpecVersion     string             `json:"specVersion"`
	SerialNumber    string             `json:"serialNumber"`
	Version         int                `json:"version"`
	Metadata        cdxMetadata        `json:"metadata"`
	Components      []cdxComponent     `json:"components"`
	Dependencies    []cdxDependency    `json:"dependencies,omitempty"`
	Vulnerabilities []cdxVulnerability `json:"vulnerabilities,omitempty"`
}

type cdxMetadata struct {
	Timestamp string        `json:"timestamp"`
	Tools     cdxTools      `json:"tools"`
	Component *cdxComponent `json:"component,omitempty"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type       string         `json:"type"`
	BOMRef     string         `json:"bom-ref,omitempty"`
	Group      string         `json:"group,omitempty"`
	Name       string         `json:"name"`
	Version    string         `json:"version,omitempty"`
	Publisher  string         `json:"publisher,omitempty"`
	PURL       string         `json:"purl,omitempty"`
	Licenses   []cdxLicense   `json:"licenses,omitempty"`
	Evidence   *cdxEvidence   `json:"evidence,omitempty"`
	Properties []cdxProperty  `json:"properties,omitempty"`
	Components []cdxComponent `json:"components,omitempty"`
}

type cdxLicense struct {
	License    *cdxLicenseName `json:"license,omitempty"`
	Expression string          `json:"expression,omitempty"`
}

type cdxLicenseName struct {
	Name string `json:"name"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

type cdxOccurrence struct {
	Location string `json:"location"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type cdxVulnerability struct {
	BOMRef  string      `json:"bom-ref"`
	ID      string      `json:"id"`
	Source  cdxSource   `json:"source"`
	Ratings []cdxRating `json:"ratings,omitempty"`
	Affects []cdxAffect `json:"affects"`
}

type cdxSource struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type cdxRating struct {
	Severity string `json:"severity"`
}

type cdxAffect struct {
	Ref string `json:"ref"`
}

var spdxLicenseExpr = regexp.MustCompile(`^[A-Za-z0-9.+-]+( (AND|OR|WITH) [A-Za-z0-9.+-]+)*$`)

func cdxLicenses(lic string) []cdxLicense {
	lic = strings.TrimSpace(lic)
	if lic == "" {
		return nil
	}
	if strings.Contains(lic, " AND ") || strings.Contains(lic, " OR ") || strings.Contains(lic, " WITH ") {
		if spdxLicenseExpr.MatchString(lic) {
			return []cdxLicense{{Expression: lic}}
		}
	}
	return []cdxLicense{{License: &cdxLicenseName{Name: lic}}}
}

func cdxTool() cdxComponent {
	return cdxComponent{Type: "application", Name: "mustra", Version: version.Version}
}

// cdxEndpoint builds one endpoint's components: one per component identity
// with every place it was found as an occurrence, and the OS packages.
func cdxEndpoint(ep sbomExportEndpoint, refPrefix string) ([]cdxComponent, []cdxVulnerability) {
	type acc struct {
		c         cdxComponent
		ecosystem string
		paths     []string
	}
	byID := map[int64]*acc{}
	var order []int64
	for _, row := range ep.Components {
		a, ok := byID[row.ComponentID]
		if !ok {
			group, name := mavenParts(row)
			typ := "library"
			if row.Kind == "application" {
				typ = "application"
			}
			props := []cdxProperty{{Name: "mustra:ecosystem", Value: row.Ecosystem}}
			if row.Owner != "" {
				props = append(props, cdxProperty{Name: "mustra:owner", Value: row.Owner})
			}
			if row.Managed != "" {
				props = append(props, cdxProperty{Name: "mustra:managed", Value: row.Managed})
			}
			a = &acc{ecosystem: row.Ecosystem, c: cdxComponent{Type: typ, BOMRef: fmt.Sprintf("%scomponent-%d", refPrefix, row.ComponentID), Group: group,
				Name: name, Version: row.Version, PURL: row.PURL, Licenses: cdxLicenses(row.License), Properties: props}}
			byID[row.ComponentID] = a
			order = append(order, row.ComponentID)
		}
		a.paths = append(a.paths, row.Path)
	}
	out := make([]cdxComponent, 0, len(order)+len(ep.OSPackages))
	// By ecosystem too: npm and PyPI both have a protobuf.
	refByKey := map[[3]string]string{}
	osRefs := map[string]string{}
	for _, id := range order {
		a := byID[id]
		occ := make([]cdxOccurrence, 0, len(a.paths))
		for _, p := range a.paths {
			occ = append(occ, cdxOccurrence{Location: p})
		}
		a.c.Evidence = &cdxEvidence{Occurrences: occ}
		out = append(out, a.c)
		key := a.c.Name
		if a.c.Group != "" {
			key = a.c.Group + ":" + a.c.Name
		}
		refByKey[[3]string{a.ecosystem, key, a.c.Version}] = a.c.BOMRef
	}
	for i, app := range ep.OSPackages {
		if app.Name == "" {
			continue
		}
		c := cdxComponent{Type: "application", BOMRef: fmt.Sprintf("%sos-package-%d", refPrefix, i), Name: app.Name, Version: app.Version,
			Publisher: app.Publisher, PURL: osPackagePURL(ep.Agent, app), Properties: []cdxProperty{{Name: "mustra:source", Value: "installed_apps"}}}
		if c.PURL != "" {
			c.Type = "library"
			if strings.HasPrefix(app.Name, "linux-image") || app.Name == "linux-lts" {
				c.Type = "operating-system"
			}
		}
		if ep.Image != nil {
			c.Properties[0].Value = "container image"
			osRefs[app.Name+"\x00"+app.Version] = c.BOMRef
		}
		out = append(out, c)
	}
	var vulns []cdxVulnerability
	byVuln := map[string]*cdxVulnerability{}
	for _, v := range ep.Vulns {
		ref := refByKey[[3]string{v.Ecosystem, v.PackageName, v.PackageVersion}]
		if ep.Image != nil && v.Ecosystem == "" {
			ref = osRefs[v.PackageName+"\x00"+v.PackageVersion]
		}
		if ref == "" {
			continue
		}
		cv, ok := byVuln[v.VulnID]
		if !ok {
			cv = &cdxVulnerability{BOMRef: refPrefix + "vuln-" + v.VulnID, ID: v.VulnID,
				Source: cdxSource{Name: "OSV", URL: "https://osv.dev/vulnerability/" + v.VulnID}}
			if url := rpmadv.URL(v.VulnID); url != "" {
				cv.Source = cdxSource{Name: rpmadv.Publisher(v.VulnID), URL: url}
			}
			if v.Severity != "" {
				cv.Ratings = []cdxRating{{Severity: v.Severity}}
			}
			byVuln[v.VulnID] = cv
		}
		cv.Affects = append(cv.Affects, cdxAffect{Ref: ref})
	}
	ids := make([]string, 0, len(byVuln))
	for id := range byVuln {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		vulns = append(vulns, *byVuln[id])
	}
	return out, vulns
}

func cdxDevice(ep sbomExportEndpoint, ref string) cdxComponent {
	a := ep.Agent
	if im := ep.Image; im != nil {
		c := cdxComponent{Type: "container", BOMRef: ref, Name: im.ImageID, Version: im.ImageID, Properties: []cdxProperty{{Name: "mustra:coverage", Value: im.Coverage}}}
		if im.OS != "" {
			c.Properties = append(c.Properties, cdxProperty{Name: "mustra:platform", Value: im.OS})
		}
		if im.Architecture != "" {
			c.Properties = append(c.Properties, cdxProperty{Name: "mustra:architecture", Value: im.Architecture})
		}
		for i, n := range im.Names {
			if i == 0 {
				c.Name = n
			}
			c.Properties = append(c.Properties, cdxProperty{Name: "mustra:image_name", Value: n})
		}
		for _, n := range im.Notes { // what may be missing from this document
			c.Properties = append(c.Properties, cdxProperty{Name: "mustra:note", Value: n})
		}
		return c
	}
	props := []cdxProperty{{Name: "mustra:agent_id", Value: a.AgentID}, {Name: "mustra:os", Value: a.OS}}
	if a.Platform != "" {
		props = append(props, cdxProperty{Name: "mustra:platform", Value: strings.TrimSpace(a.Platform + " " + a.PlatformVersion)})
	}
	for _, n := range ep.Notes {
		props = append(props, cdxProperty{Name: "mustra:note", Value: n})
	}
	return cdxComponent{Type: "device", BOMRef: ref, Name: a.Hostname, Properties: props}
}

func buildCycloneDX(name string, eps []sbomExportEndpoint, now time.Time, fleet bool) cdxDoc {
	doc := cdxDoc{BOMFormat: "CycloneDX", SpecVersion: "1.5", SerialNumber: "urn:uuid:" + uuid.NewString(), Version: 1,
		Metadata:   cdxMetadata{Timestamp: now.Format(time.RFC3339), Tools: cdxTools{Components: []cdxComponent{cdxTool()}}},
		Components: []cdxComponent{}}
	if !fleet && len(eps) == 1 {
		ep := eps[0]
		dev := cdxDevice(ep, "endpoint")
		doc.Metadata.Component = &dev
		comps, vulns := cdxEndpoint(ep, "")
		doc.Components = comps
		doc.Vulnerabilities = vulns
		deps := cdxDependency{Ref: "endpoint", DependsOn: []string{}}
		for _, c := range comps {
			deps.DependsOn = append(deps.DependsOn, c.BOMRef)
		}
		doc.Dependencies = []cdxDependency{deps}
		return doc
	}
	// A group or the fleet: each endpoint is a device carrying its own
	// components, so where each one is installed stays in the document.
	doc.Metadata.Component = &cdxComponent{Type: "application", BOMRef: "scope", Name: name,
		Properties: []cdxProperty{{Name: "mustra:endpoints", Value: fmt.Sprint(len(eps))}}}
	for i, ep := range eps {
		prefix := fmt.Sprintf("ep%d-", i+1)
		dev := cdxDevice(ep, prefix+"endpoint")
		comps, vulns := cdxEndpoint(ep, prefix)
		dev.Components = comps
		doc.Components = append(doc.Components, dev)
		doc.Vulnerabilities = append(doc.Vulnerabilities, vulns...)
	}
	return doc
}

// ---- SPDX 2.3 ----------------------------------------------------------------

type spdxDoc struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreationInfo   `json:"creationInfo"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type spdxCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
	Comment  string   `json:"comment,omitempty"`
}

type spdxPackage struct {
	Name                  string            `json:"name"`
	SPDXID                string            `json:"SPDXID"`
	VersionInfo           string            `json:"versionInfo,omitempty"`
	Supplier              string            `json:"supplier,omitempty"`
	DownloadLocation      string            `json:"downloadLocation"`
	FilesAnalyzed         bool              `json:"filesAnalyzed"`
	LicenseConcluded      string            `json:"licenseConcluded"`
	LicenseDeclared       string            `json:"licenseDeclared"`
	CopyrightText         string            `json:"copyrightText"`
	SourceInfo            string            `json:"sourceInfo,omitempty"`
	PrimaryPackagePurpose string            `json:"primaryPackagePurpose,omitempty"`
	ExternalRefs          []spdxExternalRef `json:"externalRefs,omitempty"`
	Comment               string            `json:"comment,omitempty"`
}

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

// spdxLicense is the declared license when it is a valid SPDX license
// expression, else NOASSERTION: a free-text license in the field makes
// the whole document invalid.
func spdxLicense(lic string) string {
	lic = strings.TrimSpace(lic)
	if lic != "" && spdxLicenseExpr.MatchString(lic) && !strings.EqualFold(lic, "UNKNOWN") {
		return lic
	}
	return "NOASSERTION"
}

func buildSPDX(name string, eps []sbomExportEndpoint, now time.Time, base string) spdxDoc {
	id := uuid.NewString()
	ns := "urn:uuid:" + id
	if base != "" {
		ns = strings.TrimRight(base, "/") + "/spdx/" + exportFileUnsafe.ReplaceAllString(name, "-") + "-" + id
	}
	doc := spdxDoc{SPDXVersion: "SPDX-2.3", DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", Name: "mustra SBOM: " + name,
		DocumentNamespace: ns,
		CreationInfo:      spdxCreationInfo{Created: now.Format(time.RFC3339), Creators: []string{"Tool: mustra-" + version.Version}},
		Packages:          []spdxPackage{}, Relationships: []spdxRelationship{}}
	for i, ep := range eps {
		devID := fmt.Sprintf("SPDXRef-Endpoint-%d", i+1)
		of := spdxPackage{Name: ep.Agent.Hostname, SPDXID: devID, DownloadLocation: "NOASSERTION",
			LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION", CopyrightText: "NOASSERTION",
			PrimaryPackagePurpose: "DEVICE", Comment: strings.TrimSpace(fmt.Sprintf("mustra endpoint %s; %s %s %s", ep.Agent.AgentID, ep.Agent.OS, ep.Agent.Platform, ep.Agent.PlatformVersion))}
		for _, n := range ep.Notes {
			of.Comment += ". " + n
		}
		installed := "installed package (installed_apps sensor)"
		if im := ep.Image; im != nil {
			of.Name, of.VersionInfo, of.PrimaryPackagePurpose = im.ImageID, im.ImageID, "CONTAINER"
			if len(im.Names) > 0 {
				of.Name = im.Names[0]
			}
			of.Comment = strings.Join(append([]string{"container image; " + cmp.Or(im.OS, "no distribution")}, im.Notes...), " ")
			installed = "package of the image's distribution"
		}
		doc.Packages = append(doc.Packages, of)
		doc.Relationships = append(doc.Relationships, spdxRelationship{SPDXElementID: "SPDXRef-DOCUMENT", RelationshipType: "DESCRIBES", RelatedSPDXElement: devID})
		paths := map[int64][]string{}
		var order []store.SBOMComponentRow
		for _, row := range ep.Components {
			if _, ok := paths[row.ComponentID]; !ok {
				order = append(order, row)
			}
			paths[row.ComponentID] = append(paths[row.ComponentID], row.Path)
		}
		for _, row := range order {
			pkgID := fmt.Sprintf("SPDXRef-Package-%d-%d", i+1, row.ComponentID)
			purpose := "LIBRARY"
			if row.Kind == "application" {
				purpose = "APPLICATION"
			}
			p := spdxPackage{Name: row.Name, SPDXID: pkgID, VersionInfo: row.Version, DownloadLocation: "NOASSERTION",
				LicenseConcluded: "NOASSERTION", LicenseDeclared: spdxLicense(row.License), CopyrightText: "NOASSERTION",
				PrimaryPackagePurpose: purpose, SourceInfo: "found at " + strings.Join(paths[row.ComponentID], "; "),
				Comment: "ecosystem " + row.Ecosystem}
			if row.Owner != "" {
				p.Comment += "; part of " + row.Owner
			}
			if row.PURL != "" {
				p.ExternalRefs = []spdxExternalRef{{ReferenceCategory: "PACKAGE-MANAGER", ReferenceType: "purl", ReferenceLocator: row.PURL}}
			}
			doc.Packages = append(doc.Packages, p)
			doc.Relationships = append(doc.Relationships, spdxRelationship{SPDXElementID: devID, RelationshipType: "CONTAINS", RelatedSPDXElement: pkgID})
		}
		for j, app := range ep.OSPackages {
			if app.Name == "" {
				continue
			}
			pkgID := fmt.Sprintf("SPDXRef-OSPackage-%d-%d", i+1, j)
			p := spdxPackage{Name: app.Name, SPDXID: pkgID, VersionInfo: app.Version, DownloadLocation: "NOASSERTION",
				LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION", CopyrightText: "NOASSERTION",
				PrimaryPackagePurpose: "APPLICATION", Comment: installed}
			if app.Publisher != "" {
				p.Supplier = "Organization: " + strings.ReplaceAll(app.Publisher, "\n", " ")
			}
			if purl := osPackagePURL(ep.Agent, app); purl != "" {
				p.ExternalRefs = []spdxExternalRef{{ReferenceCategory: "PACKAGE-MANAGER", ReferenceType: "purl", ReferenceLocator: purl}}
			}
			doc.Packages = append(doc.Packages, p)
			doc.Relationships = append(doc.Relationships, spdxRelationship{SPDXElementID: devID, RelationshipType: "CONTAINS", RelatedSPDXElement: pkgID})
		}
	}
	return doc
}
