package proto

import (
	"slices"
	"time"
)

// Software bill of materials: the components inside installed software,
// found on disk by the agent (internal/agent/sbom*.go), where the
// installed_apps sensor only names the software itself. See
// docs/CONCEPTS.md, "Software bill of materials".

// SensorSBOM is the snapshot kind an SBOM report travels on. Like Reveal's
// and a network survey's, it is a report rather than a periodic sensor
// row set: the server files it in its own tables (sbom_api.go), and it
// uses the durable snapshot path and the broker permission every snapshot
// already has. An older server discards it as an unknown sensor kind.
const SensorSBOM SensorKind = "sbom"

// SBOM ecosystems, in OSV's vocabulary so a component can be looked up
// there without translation. Conda is the exception: OSV has no such
// ecosystem, so those components are inventory only (SBOMOSVEcosystem).
const (
	SBOMEcosystemNPM       = "npm"
	SBOMEcosystemPyPI      = "PyPI"
	SBOMEcosystemMaven     = "Maven"
	SBOMEcosystemGo        = "Go"
	SBOMEcosystemNuGet     = "NuGet"
	SBOMEcosystemRubyGems  = "RubyGems"
	SBOMEcosystemPackagist = "Packagist"
	SBOMEcosystemCratesIO  = "crates.io"
	SBOMEcosystemConda     = "Conda"
)

// SBOMEcosystems is every ecosystem the collector reports, in the order the
// console lists them.
var SBOMEcosystems = []string{SBOMEcosystemNPM, SBOMEcosystemPyPI, SBOMEcosystemMaven, SBOMEcosystemGo, SBOMEcosystemNuGet, SBOMEcosystemRubyGems,
	SBOMEcosystemPackagist, SBOMEcosystemCratesIO, SBOMEcosystemConda}

// SBOMOSVEcosystem reports an ecosystem OSV files advisories under by that
// name. OSV refuses a whole batch that names one it does not know.
func SBOMOSVEcosystem(e string) bool {
	return e != SBOMEcosystemConda && slices.Contains(SBOMEcosystems, e)
}

// SBOMReport is one complete scan of an endpoint, published when it ends.
// It replaces the endpoint's previous SBOM as a whole.
type SBOMReport struct {
	ScannedAt  time.Time `json:"scanned_at"`
	DurationMS int64     `json:"duration_ms"`
	// Roots are the directories searched; FilesExamined counts directory
	// entries visited.
	Roots         []string `json:"roots,omitempty"`
	FilesExamined int      `json:"files_examined"`
	// Truncated is set when a limit (time, entries, components, report
	// size) ended the scan early: the list is what was found until then,
	// not everything there is. TruncatedReason names the limit.
	Truncated       bool            `json:"truncated,omitempty"`
	TruncatedReason string          `json:"truncated_reason,omitempty"`
	Errors          []string        `json:"errors,omitempty"`
	Components      []SBOMComponent `json:"components"`
	// Trigger is "schedule" or "request" (an operator's rescan).
	Trigger string `json:"trigger,omitempty"`
	// Images are the images of the endpoint's running containers, apart from
	// its own Components. Null from an agent that does not read them (before
	// 1.12.0, or told not to) or could not list them this time; empty when no
	// container runs.
	Images []SBOMImage `json:"images,omitzero"`
}

// SBOMImage is what is installed in one container image, as read from a
// container that runs it.
type SBOMImage struct {
	// ID is the engine's image ID, sha256:<hex>.
	ID string `json:"id"`
	// Engine and EngineUser are as in ContainerInfo: what a user's own engine
	// says is that user's word.
	Engine     string `json:"engine,omitempty"`
	EngineUser string `json:"engine_user,omitempty"`
	// Names are the references its containers were created from, Containers
	// the containers' names.
	Names      []string `json:"names,omitempty"`
	Containers []string `json:"containers,omitempty"`
	// OSID and OSVersion are the image's own distribution: ID and VERSION_ID
	// in its os-release, not the host's. Empty for an image without one.
	OSID      string `json:"os_id,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	OSName    string `json:"os_name,omitempty"`
	// Architecture is what the image was built for, as its engine names it:
	// amd64, arm64 (agent 1.15.0).
	Architecture string    `json:"architecture,omitempty"`
	ReadAt       time.Time `json:"read_at,omitzero"`
	// Incomplete is why the lists are not everything in the image; empty when
	// it was read to its end.
	Incomplete string `json:"incomplete,omitempty"`
	// Changed: every container of the image had changed its software, so the
	// lists may include what was installed in one since it was created.
	Changed bool `json:"changed,omitempty"`
	// Packages are the distribution's, Components the language packages that
	// none of those own.
	Packages   []SBOMImagePackage `json:"packages,omitempty"`
	Components []SBOMComponent    `json:"components,omitempty"`
}

// SBOMImagePackage is one distribution package in an image. Source and
// SourceVersion are the source package it was built from, when they differ
// from its own name and version.
type SBOMImagePackage struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	// Module is the rpm module stream it is from, "nodejs:20", and Vendor who
	// built an rpm package when that is not the distribution (agent 1.13.0).
	Module string `json:"module,omitempty"`
	Vendor string `json:"vendor,omitempty"`
}

// SBOMComponent is one library or application found on disk.
type SBOMComponent struct {
	// Ecosystem is one of SBOMEcosystems.
	Ecosystem string `json:"ecosystem"`
	// Name is the name the ecosystem's advisories use: a Maven component
	// is "group:artifact", a Go module its module path.
	Name    string `json:"name"`
	Version string `json:"version"`
	// PURL is the package URL (github.com/package-url/purl-spec).
	PURL string `json:"purl,omitempty"`
	// Path is where it was found. A component inside an archive is named
	// "outer.jar!/BOOT-INF/lib/inner.jar".
	Path string `json:"path"`
	// Owner is the application or project that carries it, where the
	// layout says so: the project directory above node_modules, the
	// Python environment, the outer archive, the Go binary.
	Owner string `json:"owner,omitempty"`
	// Kind is "library" or "application" (a Go binary's main module).
	Kind    string `json:"kind,omitempty"`
	License string `json:"license,omitempty"`
	// Managed is "os" for a component installed by the operating system's
	// package manager (under /usr on Linux, say), whose advisories are the
	// distribution's: the vulnerability scan already covers it through
	// the OS package and leaves it out, since a distribution backports
	// fixes without changing the upstream version.
	Managed string `json:"managed,omitempty"`
}
