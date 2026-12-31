package server

import (
	"cmp"
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/rpmadv"
	"github.com/mustra-dev/mustra/internal/store"
)

// What is installed in the images endpoints run containers of. It arrives in
// the SBOM report (proto.SBOMReport.Images), is looked up by the image's own
// distribution and release in the vulnerability scan, and is shown per image.
// It stays out of the endpoint's own findings and counts: the fix is a newer
// image, not a patch on the endpoint.

// Bounds on the images of one report; the agent's own are far below.
const (
	maxReportImages     = 300
	maxImagePackages    = 20_000
	maxImageLabels      = 100
	maxImageReportItems = 100_000 // packages and components of all together
)

var reportImageIDRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// cleanLabel is text out of an image as it may be stored and shown: names and
// versions have no control characters.
func cleanLabel(s string, n int) string {
	return clipUTF8(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)), n)
}

// normalizeSBOMImages bounds and cleans the images of a report. Null stays
// null: the endpoint did not say, which is not the same as running none.
func normalizeSBOMImages(images []proto.SBOMImage) []proto.SBOMImage {
	if images == nil {
		return nil
	}
	out := make([]proto.SBOMImage, 0, min(len(images), maxReportImages))
	type identity struct{ engine, user, id string }
	seen := map[identity]bool{}
	room := maxImageReportItems
	for _, im := range images {
		if len(out) == maxReportImages {
			break
		}
		im.Engine, im.EngineUser = cleanLabel(im.Engine, 64), cleanLabel(im.EngineUser, 256)
		key := identity{im.Engine, im.EngineUser, im.ID}
		if !reportImageIDRe.MatchString(im.ID) || seen[key] {
			continue
		}
		seen[key] = true
		im.OSID, im.OSVersion, im.OSName = cleanLabel(im.OSID, 64), cleanLabel(im.OSVersion, 64), cleanLabel(im.OSName, 200)
		im.Architecture = cleanLabel(im.Architecture, 32)
		im.Incomplete = cleanLabel(im.Incomplete, 500)
		im.Names, im.Containers = cleanLabels(im.Names), cleanLabels(im.Containers)
		if im.ReadAt.After(time.Now().Add(5 * time.Minute)) {
			im.ReadAt = time.Now().UTC()
		}
		cut := false
		packages := make([]proto.SBOMImagePackage, 0, min(len(im.Packages), maxImagePackages))
		for _, p := range im.Packages {
			if cut = len(packages) == maxImagePackages || room == 0; cut {
				break
			}
			p.Name, p.Version = cleanLabel(p.Name, 512), cleanLabel(p.Version, 256)
			p.Source, p.SourceVersion = cleanLabel(p.Source, 512), cleanLabel(p.SourceVersion, 256)
			p.Module, p.Vendor = cleanLabel(p.Module, 256), cleanLabel(p.Vendor, 256)
			if p.Name == "" || p.Version == "" {
				continue
			}
			packages, room = append(packages, p), room-1
		}
		components := make([]proto.SBOMComponent, 0, min(len(im.Components), maxImagePackages))
		for _, c := range im.Components {
			if len(components) == maxImagePackages || room == 0 {
				cut = true
				break
			}
			c.Name, c.Version, c.Path = cleanLabel(c.Name, 512), cleanLabel(c.Version, 128), cleanLabel(c.Path, 4096)
			if c.Name == "" || c.Version == "" || !slices.Contains(proto.SBOMEcosystems, c.Ecosystem) {
				continue
			}
			if !sbomKinds[c.Kind] {
				c.Kind = "library"
			}
			components = append(components, proto.SBOMComponent{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, Path: c.Path, Kind: c.Kind})
			room--
		}
		if cut && im.Incomplete == "" {
			im.Incomplete = "it holds more software than the server keeps"
		}
		im.Packages, im.Components = packages, components
		out = append(out, im)
	}
	return out
}

func cleanLabels(list []string) []string {
	var out []string
	for _, s := range list {
		if s = cleanLabel(s, 512); s != "" && len(out) < maxImageLabels && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// containerImagesOf are a normalised report's images as they are stored.
func containerImagesOf(images []proto.SBOMImage) []store.ContainerImage {
	if images == nil {
		return nil
	}
	out := make([]store.ContainerImage, 0, len(images))
	for _, im := range images {
		row := store.ContainerImage{Engine: im.Engine, EngineUser: im.EngineUser, ImageID: im.ID, Names: im.Names, Containers: im.Containers,
			Incomplete: im.Incomplete, Changed: im.Changed,
			Content: store.ContainerImageContent{OSID: im.OSID, OSVersion: im.OSVersion, OSName: im.OSName, Architecture: im.Architecture, Packages: im.Packages, Components: im.Components}}
		if !im.ReadAt.IsZero() {
			row.ReadAt = &im.ReadAt
		}
		out = append(out, row)
	}
	return out
}

// ---- matching ------------------------------------------------------------

// imageLookup is what the vulnerability scan asks about one image's contents.
type imageLookup struct {
	contentID int64
	source    distroSource
	// osPackages is set when there are distribution packages to look up, and
	// unmatched why some of them cannot be.
	osPackages bool
	unmatched  string
	others     string // packages of vendors that nothing covers
	prepared   []distroPackage
	packages   []imageLookupPackage
}

type imageLookupPackage struct {
	key           pkgKey
	ecosystem     string // the component's; empty for a distribution package
	name, version string
	pkg           *distroPackage // of an rpm distribution or Wolfi
}

func lookupImage(c store.ContainerImageContent) imageLookup {
	l := imageLookup{contentID: c.ID, source: distroSourceOf(c.OSID, c.OSVersion, c.Architecture), osPackages: len(c.Packages) > 0}
	if l.source.release != "" || l.source.epel != "" {
		apps := make([]proto.InstalledApp, 0, len(c.Packages))
		for _, p := range c.Packages {
			apps = append(apps, proto.InstalledApp{Name: p.Name, Version: p.Version, Source: p.Source, SourceVersion: p.SourceVersion, Module: p.Module, Publisher: p.Vendor})
		}
		l.prepared, l.unmatched, l.others = distroPackages(l.source, apps)
		for _, p := range l.prepared {
			of := &p
			if !l.source.rpm && !l.source.binary {
				of = nil
			}
			for _, k := range p.keys(l.source) {
				l.packages = append(l.packages, imageLookupPackage{key: k, name: p.name, version: p.version, pkg: of})
			}
		}
	}
	for _, comp := range c.Components {
		if proto.SBOMOSVEcosystem(comp.Ecosystem) {
			l.packages = append(l.packages, imageLookupPackage{key: pkgKey{comp.Ecosystem, comp.Name, comp.Version},
				ecosystem: comp.Ecosystem, name: comp.Name, version: comp.Version})
		}
	}
	return l
}

// recordImageFindings files what the scan found with each image's contents.
func (s *Server) recordImageFindings(ctx context.Context, lookups []imageLookup, idsByKey map[pkgKey][]string, covered map[string]bool, details map[string]store.VulnDetail, streams streamFixes) {
	for _, l := range lookups {
		found := []store.ImageVulnerability{}
		seen := map[[3]string]bool{}
		for _, p := range l.packages {
			if p.ecosystem == "" && !coveredKey(covered, l.source, p.key) {
				continue
			}
			for _, id := range idsByKey[p.key] {
				v := store.ImageVulnerability{Ecosystem: p.ecosystem, PackageName: p.name, PackageVersion: p.version, VulnID: id, Severity: details[id].Severity}
				switch {
				case p.pkg != nil:
					fixed, ok := p.pkg.appliesTo(details[id], p.key)
					at := [3]string{p.name, p.version, oncePerFlaw(id, details[id])}
					if !ok || seen[at] {
						continue
					}
					seen[at] = true
					v.FixedVersion, v.SuppressedReason = fixed, streams.reason(p.key, details[id])
				case p.ecosystem == "":
					v.Severity, v.SuppressedReason = s.gradeOSFinding(details[id], id, p.key.ecosystem, p.key.name, p.key.version, l.source.debian)
					v.FixedVersion = osFix(details[id], l.source.release, p.key.name, p.key.version)
				default:
					v.FixedVersion = componentFix(details[id], p.ecosystem, p.name, p.version)
				}
				v.Suppressed = v.SuppressedReason != ""
				found = append(found, v)
			}
		}
		unmatched := l.osPackages && !covered[l.source.release]
		reason := l.unmatched
		if unmatched && (l.source.centos || rpmadv.Has(l.source.release)) {
			reason = uncoveredReason(l.source)
		} else if unmatched {
			reason = "" // imageCoverage names the distribution
		}
		match := store.ImageMatch{PackagesUnmatched: unmatched, UnmatchedReason: reason, EPELUnmatched: epelUnmatched(l.prepared, covered), OtherVendors: l.others}
		if note := s.feedNotes(l.source, l.prepared); note != "" && !unmatched {
			match.UnmatchedReason = strings.TrimSpace(reason + " " + note)
		}
		if err := s.store.ReplaceImageVulnerabilities(ctx, l.contentID, match, found); err != nil {
			s.logger.Warn("storing container image vulnerabilities failed", "content", l.contentID, "error", err)
		}
	}
}

// ---- reading -------------------------------------------------------------

// Coverage of an image: only a complete one without findings has none known.
const (
	imageCoverageComplete = "complete"
	imageCoveragePartial  = "partial"
	imageCoveragePending  = "pending"
)

// containerImageEndpoint is an endpoint that runs containers of an image.
type containerImageEndpoint struct {
	AgentID    string   `json:"agent_id"`
	Hostname   string   `json:"hostname"`
	Online     bool     `json:"online"`
	Engine     string   `json:"engine,omitempty"`
	Containers []string `json:"containers"`
	// Emulated: the image is built for another kind of processor than the
	// endpoint has, so its containers run translated, and slower.
	Emulated bool `json:"emulated,omitempty"`
}

// emulated reports whether an image for one architecture needs translating on
// another. 32-bit images of the same family run as they are.
func emulated(image, host string) bool {
	family := map[string]string{"amd64": "x86", "386": "x86", "arm64": "arm", "arm": "arm"}
	of, on := family[image], family[host]
	return of != "" && on != "" && of != on
}

// containerImageRow is an image and who runs it. Endpoints that report
// different contents for one image are listed apart.
type containerImageRow struct {
	// ID names this row in GET /api/containers/images/{id}.
	ID int64 `json:"id"`
	// ImageID is the engine's, sha256:<hex>.
	ImageID string `json:"image_id"`
	// EngineUser is whose own engine it runs on; what that engine says is the
	// user's word. Empty for the host's.
	EngineUser string                   `json:"engine_user,omitempty"`
	Names      []string                 `json:"names"`
	Endpoints  []containerImageEndpoint `json:"endpoints"`
	// OS is the image's own distribution; empty when it has none.
	OS string `json:"os,omitempty"`
	// Architecture is what the image was built for: amd64, arm64. Empty until
	// its endpoints have agent 1.15.0.
	Architecture string `json:"architecture,omitempty"`
	Packages     int    `json:"packages"`   // the distribution's
	Components   int    `json:"components"` // language packages no distribution package owns
	// Coverage is "complete" when everything in the image was read and looked
	// up, "partial" when not (Notes say what is missing), and "pending" until
	// the next vulnerability scan. Only a complete image without
	// vulnerabilities has none that are known.
	Coverage string   `json:"coverage"`
	Notes    []string `json:"notes"`
	// Severities counts the open vulnerabilities (critical, high, medium,
	// low, unknown), one in several packages once.
	Severities map[string]int `json:"severities"`
	// Suppressed counts those the distribution says need no action.
	Suppressed int        `json:"suppressed"`
	ReadAt     *time.Time `json:"read_at"`
	// MatchedAt is when the vulnerability scan last looked it up.
	MatchedAt *time.Time `json:"matched_at"`

	contentID int64
	rowIDs    []int64
}

// containerImagesResponse is what GET /api/containers/images answers.
type containerImagesResponse struct {
	Images []containerImageRow `json:"images"`
	// Reporting is how many of the endpoints asked about have reported what
	// is in their images; it takes agent 1.12.0.
	Reporting int `json:"reporting"`
}

// containerImageFinding is a known vulnerability of a package in an image.
type containerImageFinding struct {
	VulnID string `json:"vuln_id"`
	// Ecosystem is the language package's; empty for a distribution package.
	Ecosystem string   `json:"ecosystem,omitempty"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Severity  string   `json:"severity"`
	Summary   string   `json:"summary,omitempty"`
	CVEIDs    []string `json:"cve_ids"`
	// FixedVersion is the package version with the fix, when known; an image
	// built with it is what brings it.
	FixedVersion     string `json:"fixed_version,omitempty"`
	Suppressed       bool   `json:"suppressed"`
	SuppressedReason string `json:"suppressed_reason,omitempty"`
}

// containerImageComponent is a language package in an image.
type containerImageComponent struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Path      string `json:"path"`
}

// containerImageDetail is what GET /api/containers/images/{id} answers.
type containerImageDetail struct {
	Image           containerImageRow         `json:"image"`
	Vulnerabilities []containerImageFinding   `json:"vulnerabilities"`
	Packages        []proto.SBOMImagePackage  `json:"packages"`
	Components      []containerImageComponent `json:"components"`
}

var imageSeverityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}

func knownSeverity(s string) string {
	if _, ok := imageSeverityRank[s]; ok {
		return s
	}
	return "unknown"
}

// imageCoverage says how far no finding can be read as none known.
func imageCoverage(im store.ContainerImage, support osSupport) (string, []string) {
	c, notes := im.Content, []string{}
	if im.Incomplete != "" {
		notes = append(notes, "It could not be read completely: "+strings.TrimSuffix(im.Incomplete, ".")+".")
	}
	if c.PackageCount == 0 && c.ComponentCount == 0 && im.Incomplete == "" {
		notes = append(notes, "No software that mustra recognises was found in it.")
	}
	if c.UnmatchedReason != "" {
		notes = append(notes, c.UnmatchedReason)
	} else if c.PackagesUnmatched {
		name := cmp.Or(c.OSName, strings.TrimSpace(c.OSID+" "+c.OSVersion), "its distribution")
		notes = append(notes, "Its distribution packages are not matched: the vulnerability sources do not cover "+name+".")
	}
	for _, n := range []string{c.EPELUnmatched, c.OtherVendors} {
		if n != "" {
			notes = append(notes, n)
		}
	}
	if support.Ended {
		// Its advisories stop, which looks like nothing new being found.
		notes = append(notes, support.endOfLife()+": what has been found in its packages since may be missing here, and is not fixed.")
	}
	if c.OnlyListed > 0 {
		notes = append(notes, "Its Conda packages are listed but not matched: there is no vulnerability source for them.")
	}
	coverage := imageCoverageComplete
	if len(notes) > 0 {
		coverage = imageCoveragePartial
	} else if c.MatchedAt == nil {
		coverage = imageCoveragePending
	}
	if im.Changed {
		notes = append(notes, "Software was changed inside every container of this image, so the list can include what was installed since.")
	}
	return coverage, notes
}

func (s *Server) listContainerImages(ctx context.Context, agentID string) (containerImagesResponse, error) {
	resp := containerImagesResponse{Images: []containerImageRow{}}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return resp, err
	}
	byID := map[string]store.AgentRecord{}
	for _, a := range agents {
		byID[a.AgentID] = a
	}
	scans, err := s.store.ListSBOMScans(ctx)
	if err != nil {
		return resp, err
	}
	for _, sc := range scans {
		if _, ok := byID[sc.AgentID]; ok && sc.ImagesRead && (agentID == "" || sc.AgentID == agentID) {
			resp.Reporting++
		}
	}
	images, err := s.store.ListContainerImages(ctx, agentID)
	if err != nil {
		return resp, err
	}
	// The host's engines agree on what an image ID is. A user's own can say
	// anything under it, so their images are never put together with others.
	type group struct {
		imageID    string
		contentID  int64
		incomplete string
		changed    bool
		agent      string
		user       string
	}
	at := map[group]int{}
	contents := []int64{}
	now := time.Now()
	for _, im := range images {
		agent, ok := byID[im.AgentID]
		if !ok {
			continue
		}
		key := group{im.ImageID, im.ContentID, im.Incomplete, im.Changed, "", ""}
		if im.EngineUser != "" {
			key.agent, key.user = im.AgentID, im.EngineUser
		}
		i, ok := at[key]
		if !ok {
			i = len(resp.Images)
			at[key] = i
			support, _ := s.osSupportFor(im.Content.OSID, im.Content.OSVersion, now)
			coverage, notes := imageCoverage(im, support)
			resp.Images = append(resp.Images, containerImageRow{ID: im.ID, ImageID: im.ImageID, EngineUser: im.EngineUser, Names: []string{},
				Endpoints: []containerImageEndpoint{}, OS: cmp.Or(im.Content.OSName, strings.TrimSpace(im.Content.OSID+" "+im.Content.OSVersion)), Architecture: im.Content.Architecture,
				Packages: im.Content.PackageCount, Components: im.Content.ComponentCount, Coverage: coverage, Notes: notes,
				Severities: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
				ReadAt:     im.ReadAt, MatchedAt: im.Content.MatchedAt, contentID: im.ContentID})
			contents = append(contents, im.ContentID)
		}
		row := &resp.Images[i]
		row.rowIDs = append(row.rowIDs, im.ID)
		for _, n := range im.Names {
			if !slices.Contains(row.Names, n) {
				row.Names = append(row.Names, n)
			}
		}
		if im.ReadAt != nil && (row.ReadAt == nil || im.ReadAt.After(*row.ReadAt)) {
			row.ReadAt = im.ReadAt
		}
		row.Endpoints = append(row.Endpoints, containerImageEndpoint{AgentID: agent.AgentID, Hostname: agent.Hostname, Online: agent.Online, Emulated: emulated(im.Content.Architecture, agent.Arch),
			Engine: im.Engine, Containers: nonNil(im.Containers)})
	}
	counts, err := s.store.CountImageVulnerabilities(ctx, contents)
	if err != nil {
		return resp, err
	}
	for i := range resp.Images {
		row := &resp.Images[i]
		slices.Sort(row.Names)
		slices.SortFunc(row.Endpoints, func(a, b containerImageEndpoint) int {
			return cmp.Or(cmp.Compare(a.Hostname, b.Hostname), cmp.Compare(a.AgentID, b.AgentID))
		})
		for _, c := range counts[row.contentID] {
			if c.Suppressed {
				row.Suppressed += c.Count
			} else {
				row.Severities[knownSeverity(c.Severity)] += c.Count
			}
		}
	}
	slices.SortStableFunc(resp.Images, func(a, b containerImageRow) int {
		for _, sev := range []string{"critical", "high", "medium", "low", "unknown"} {
			if d := cmp.Compare(b.Severities[sev], a.Severities[sev]); d != 0 {
				return d
			}
		}
		return cmp.Or(slices.Compare(a.Names, b.Names), cmp.Compare(a.ID, b.ID))
	})
	return resp, nil
}

// GET /api/containers/images
func (s *Server) handleContainerImages(w http.ResponseWriter, r *http.Request) {
	agentID := r.URL.Query().Get("agent_id")
	// As for the containers themselves: one endpoint's are its sensor.
	if agentID != "" && !s.requireSensor(w, r, string(proto.SensorContainers)) {
		return
	}
	resp, err := s.listContainerImages(r.Context(), agentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, resp)
}

// containerImage returns the row an ID names, or nil when nothing runs that
// image any more.
func (s *Server) containerImage(ctx context.Context, id int64) (*containerImageRow, error) {
	list, err := s.listContainerImages(ctx, "")
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list.Images, func(row containerImageRow) bool { return slices.Contains(row.rowIDs, id) })
	if i < 0 {
		return nil, nil
	}
	return &list.Images[i], nil
}

// GET /api/containers/images/{id}
func (s *Server) handleContainerImage(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "the image id must be a number", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	image, err := s.containerImage(ctx, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if image == nil {
		http.Error(w, "no endpoint runs that image any more", http.StatusNotFound)
		return
	}
	resp := containerImageDetail{Image: *image, Vulnerabilities: []containerImageFinding{}, Packages: []proto.SBOMImagePackage{}, Components: []containerImageComponent{}}
	contents, err := s.store.ListImageContents(ctx, []int64{resp.Image.contentID})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, c := range contents {
		resp.Packages = append(resp.Packages, c.Packages...)
		for _, comp := range c.Components {
			resp.Components = append(resp.Components, containerImageComponent{Ecosystem: comp.Ecosystem, Name: comp.Name, Version: comp.Version, Path: comp.Path})
		}
	}
	found, err := s.store.ListImageVulnerabilities(ctx, resp.Image.contentID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ids := map[string]bool{}
	for _, v := range found {
		ids[v.VulnID] = true
	}
	unique := make([]string, 0, len(ids))
	for id := range ids {
		unique = append(unique, id)
	}
	details, err := s.store.GetCachedVulnDetails(ctx, unique)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, v := range found {
		d := details[v.VulnID]
		f := containerImageFinding{VulnID: v.VulnID, Ecosystem: v.Ecosystem, Package: v.PackageName, Version: v.PackageVersion,
			Severity: knownSeverity(v.Severity), Summary: d.Summary, CVEIDs: nonNil(d.CVEIDs), Suppressed: v.Suppressed, SuppressedReason: v.SuppressedReason}
		if f.FixedVersion = v.FixedVersion; f.FixedVersion == "" && v.Ecosystem != "" && d.OldFixes() {
			f.FixedVersion = d.FixedVersions[v.PackageName]
		}
		resp.Vulnerabilities = append(resp.Vulnerabilities, f)
	}
	slices.SortStableFunc(resp.Vulnerabilities, func(a, b containerImageFinding) int {
		if a.Suppressed != b.Suppressed {
			if a.Suppressed {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(imageSeverityRank[a.Severity], imageSeverityRank[b.Severity]), cmp.Compare(a.Package, b.Package), cmp.Compare(a.VulnID, b.VulnID))
	})
	writeJSONResponse(w, resp)
}
