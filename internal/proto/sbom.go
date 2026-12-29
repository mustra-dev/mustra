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
