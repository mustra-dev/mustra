package server

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/pkgdb"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/server/osv"
	"github.com/mustra-dev/mustra/internal/server/rpmadv"
	"github.com/mustra-dev/mustra/internal/server/rpmver"
	"github.com/mustra-dev/mustra/internal/store"
)

// Where the advisories of each distribution release are, and how a package of
// it is looked up. An advisory is about a package as one release ships it:
// the same upstream version is fixed in one and open in another. So a package
// is only ever asked about under its own release, and a release that nothing
// covers is said to be not matched, never clean.

// distroSource is one release's advisories.
type distroSource struct {
	// release names it, as the ecosystem its coverage is probed with; empty
	// when the sources have nothing by that name.
	release string
	// ecosystems are OSV's for the release. Red Hat and SUSE file advisories
	// by repository or product, each of which holds other packages.
	ecosystems []string
	// extra are the ones only a few packages are in, by the start of their
	// names.
	extra map[string][]string
	// binary and source say which of a package's names advisories use.
	binary, source bool
	rpm            bool
	// epel is where its packages from EPEL are looked up, and oracleEPEL
	// where Oracle's rebuilds of those are.
	epel, oracleEPEL string
	centos           bool
	// vendor is how the vendor of its own packages starts, in lower case, when
	// pkgdb.DistributionVendor does not know it.
	vendor string
	debian string // the release's codename in Debian's tracker
	rhel   string // the major version of Red Hat's own, for its extended-support streams
}

var (
	debianReleaseRe = regexp.MustCompile(`^([0-9]{1,3})(?:\.[0-9]{1,3})?$`)
	ubuntuReleaseRe = regexp.MustCompile(`^[0-9]{2}\.[0-9]{2}$`)
	alpineReleaseRe = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,3})(?:\.[0-9]{1,3})?$`)
	rhelReleaseRe   = regexp.MustCompile(`^([0-9]{1,2})(?:\.[0-9]{1,2}){0,2}$`)
	fedoraReleaseRe = regexp.MustCompile(`^[0-9]{2,3}$`)
	suseReleaseRe   = regexp.MustCompile(`^([0-9]{1,2})(?:\.([0-9]{1,2}))?$`)
)

// rhelMinors is how many minor releases of RHEL 10 and later are asked about:
// from there on Red Hat files an advisory under the minor release it came out
// for, and a host that stayed on an older one needs it all the same.
const rhelMinors = 11

// distroSourceOf finds the source for a distribution, by its ID in os-release
// or the agent's name for the platform. arch is the endpoint's or image's, as Go
// names it; empty for an image whose agent does not say.
func distroSourceOf(id, version, arch string) distroSource {
	d := distroRelease(id, version, arch)
	d.centos = strings.EqualFold(id, "centos")
	switch strings.ToLower(id) {
	case "rhel", "redhat", "rocky", "almalinux", "centos", "oracle", "ol":
		m := rhelReleaseRe.FindStringSubmatch(strings.TrimSpace(version))
		if m == nil {
			break
		}
		if n, _ := strconv.Atoi(m[1]); n < 7 {
			break
		}
		if d.epel = "EPEL:" + m[1]; m[1] == "10" {
			// Since then each minor release has its own.
			if parts := strings.Split(strings.TrimSpace(version), "."); len(parts) > 1 {
				d.epel += "." + parts[1]
			}
		}
		if rpmadv.Has(d.release) {
			d.oracleEPEL = d.epel + "/" + d.release
		}
	}
	return d
}

func distroRelease(id, version, arch string) distroSource {
	major := func() string {
		if m := rhelReleaseRe.FindStringSubmatch(version); m != nil {
			return m[1]
		}
		return ""
	}
	version = strings.TrimSpace(version)
	switch strings.ToLower(id) {
	case "debian":
		if m := debianReleaseRe.FindStringSubmatch(version); m != nil {
			r := "Debian:" + m[1]
			return distroSource{release: r, ecosystems: []string{r}, source: true, debian: debsec.ReleaseForVersion(version)}
		}
	case "ubuntu":
		if ubuntuReleaseRe.MatchString(version) {
			r := "Ubuntu:" + version
			return distroSource{release: r, ecosystems: []string{r}, source: true}
		}
	case "alpine":
		if m := alpineReleaseRe.FindStringSubmatch(version); m != nil {
			r := "Alpine:v" + m[1]
			return distroSource{release: r, ecosystems: []string{r}, source: true}
		}
	case "wolfi":
		// Both roll, and have one set of advisories by the package's own name.
		return distroSource{release: "Wolfi", ecosystems: []string{"Wolfi"}, binary: true}
	case "chainguard":
		return distroSource{release: "Chainguard", ecosystems: []string{"Chainguard"}, binary: true}
	case "rhel", "redhat":
		m := major()
		d := distroSource{release: "Red Hat:enterprise_linux:" + m, binary: true, rpm: true, rhel: m}
		repo := func(name string) string { return "Red Hat:enterprise_linux:" + m + "::" + name }
		switch n, _ := strconv.Atoi(m); {
		case n == 7:
			d.ecosystems = []string{repo("server"), repo("workstation"), repo("client"), repo("computenode"), "Red Hat:rhel_els:7"}
		case n == 8 || n == 9:
			d.ecosystems = []string{repo("baseos"), repo("appstream"), repo("crb"), repo("highavailability"), repo("resilientstorage"), repo("supplementary")}
			d.extra = map[string][]string{"kernel-rt": {repo("realtime"), repo("nfv")}}
		case n >= 10:
			for i := range rhelMinors {
				d.ecosystems = append(d.ecosystems, fmt.Sprintf("Red Hat:enterprise_linux:%d.%d", n, i))
			}
		default:
			return distroSource{rpm: true}
		}
		if d.extra == nil {
			d.extra = map[string][]string{}
		}
		d.extra["openvswitch"], d.extra["ovn"] = []string{repo("fastdatapath")}, []string{repo("fastdatapath")}
		return d
	case "rocky":
		if m := major(); m != "" {
			r := "Rocky Linux:" + m
			// By the source package, and in some newer records only by the
			// packages built from it.
			return distroSource{release: r, ecosystems: []string{r}, source: true, binary: true, rpm: true}
		}
	case "almalinux":
		if m := major(); m != "" {
			r := "AlmaLinux:" + m
			return distroSource{release: r, ecosystems: []string{r}, binary: true, rpm: true}
		}
	case "amzn", "amazon":
		if version == "2023" || strings.HasPrefix(version, "2023.") {
			return distroSource{release: amazonRelease, ecosystems: []string{amazonRelease}, binary: true, rpm: true}
		}
		return distroSource{rpm: true}
	case "oracle", "ol":
		machine := "x86_64"
		if arch == "arm64" {
			machine = "aarch64"
		}
		if r := "Oracle Linux:" + major() + ":" + machine; rpmadv.Has(r) {
			return distroSource{release: r, ecosystems: []string{r}, binary: true, rpm: true, vendor: "oracle america"}
		}
	case "fedora":
		if fedoraReleaseRe.MatchString(version) {
			r := "Fedora:" + version
			return distroSource{release: r, ecosystems: []string{r}, source: true, rpm: true, vendor: fedoraVendor}
		}
	case "opensuse-tumbleweed":
		return distroSource{release: "openSUSE:Tumbleweed", ecosystems: []string{"openSUSE:Tumbleweed"}, source: true, rpm: true}
	case "opensuse-leap", "opensuse-leap-micro", "sles", "sles_sap", "sled", "sle-micro", "sl-micro":
		if m := suseReleaseRe.FindStringSubmatch(version); m != nil {
			if e := suseEcosystems(strings.ToLower(id), m[1], m[2]); len(e) > 0 {
				return distroSource{release: e[0], ecosystems: e, source: true, rpm: true}
			}
		}
	}
	return distroSource{rpm: rpmPlatform(id)}
}

const (
	amazonRelease = "Amazon Linux:2023"
	// fedoraVendor is also what EPEL's packages have.
	fedoraVendor = "fedora project"
)

func rpmPlatform(id string) bool {
	switch strings.ToLower(id) {
	case "fedora", "centos", "oracle", "ol", "scientific", "cloudlinux", "azurelinux", "mariner", "openeuler", "anolis", "mageia", "photon",
		"rocky", "almalinux", "amzn", "amazon", "opensuse", "opensuse-leap", "opensuse-leap-micro", "opensuse-tumbleweed", "opensuse-microos",
		"opensuse-slowroll", "suse", "sles", "sles_sap", "sled", "sle-micro", "sl-micro":
		return true
	}
	return false
}

// suseEcosystems are the products SUSE files a release's advisories under.
func suseEcosystems(id, major, minor string) []string {
	if minor == "" {
		minor = "0"
	}
	dotted := major + "." + minor
	n, _ := strconv.Atoi(major)
	switch id {
	case "opensuse-leap":
		return []string{"openSUSE:Leap " + dotted}
	case "opensuse-leap-micro":
		return []string{"openSUSE:Leap Micro " + dotted}
	case "sle-micro", "sl-micro":
		if n >= 6 {
			return []string{"SUSE:Linux Micro " + dotted}
		}
		return []string{"SUSE:Linux Enterprise Micro " + dotted}
	}
	if n >= 16 {
		return []string{"SUSE:Linux Enterprise Server " + dotted, "SUSE:Linux Enterprise Server for SAP applications " + dotted,
			"SUSE:Linux Enterprise High Availability Extension " + dotted}
	}
	sp := major
	if minor != "0" {
		sp += " SP" + minor
	}
	if n < 15 {
		return []string{"SUSE:Linux Enterprise Server " + sp, "SUSE:Linux Enterprise Server " + sp + "-LTSS",
			"SUSE:Linux Enterprise Server LTSS Extended Security " + sp, "SUSE:Linux Enterprise Server for SAP Applications " + sp}
	}
	var out []string
	for _, m := range []string{"Basesystem", "Server Applications", "Desktop Applications", "Development Tools", "Web and Scripting", "Containers",
		"Legacy", "Public Cloud", "Python 3", "Package Hub"} {
		out = append(out, "SUSE:Linux Enterprise Module for "+m+" "+sp)
	}
	// What was fixed after general support ended is only filed under these. A
	// server without the contract does not get the fix, but has the flaw.
	return append(out, "SUSE:Linux Enterprise Server "+sp+"-LTSS", "SUSE:Linux Enterprise Server for SAP Applications "+sp,
		"SUSE:Linux Enterprise High Availability Extension "+sp, "SUSE:Linux Enterprise Workstation Extension "+sp)
}

func (d distroSource) ecosystemsFor(name string) []string {
	for prefix, more := range d.extra {
		if strings.HasPrefix(name, prefix) {
			return append(slices.Clone(d.ecosystems), more...)
		}
	}
	return d.ecosystems
}

// --- whether a release is covered -------------------------------------------

// OSV answers for a release it has nothing about, because it is too new or its
// support has ended, exactly as for one without vulnerabilities. So each
// release is also asked about packages older than any: one with advisories has
// dozens for them. A few is what ended releases are left with.
const coveredReleaseFindings = 5

func (d distroSource) probes() []osv.PackageQuery {
	if d.release == "" || rpmadv.Has(d.release) {
		return nil
	}
	version := "0"
	if strings.HasPrefix(d.release, "Alpine:") || !d.rpm && d.binary {
		version = "0-r0"
	}
	names := []string{"curl"}
	if d.rpm {
		// A release that just came out has few for any one package.
		names = append(names, "glibc", "libxml2", "openssl", "openssl-3", "expat", "sqlite3", "systemd", "vim")
	}
	var out []osv.PackageQuery
	for _, e := range d.ecosystems {
		for _, n := range names {
			out = append(out, osv.PackageQuery{Ecosystem: e, Name: n, Version: version})
		}
	}
	return out
}

// --- packages ----------------------------------------------------------------

// distroPackage is an installed package as advisories are looked up for it.
type distroPackage struct {
	name, version string // as the package manager shows them
	evr           string // [epoch:]version-release
	source        string
	sourceEVR     string
	module        string // the rpm module stream, "nodejs:20"
	epel          string // the ecosystem, for one that can only be EPEL's
	orEPEL        string // and for one that may be
}

func (p distroPackage) keys(d distroSource) []pkgKey {
	if p.epel != "" {
		return []pkgKey{{p.epel, p.source, p.sourceEVR}}
	}
	var out []pkgKey
	if p.orEPEL != "" {
		out = append(out, pkgKey{p.orEPEL, p.source, p.sourceEVR})
	}
	for _, e := range d.ecosystemsFor(p.name) {
		if d.source {
			out = append(out, pkgKey{e, p.source, p.sourceEVR})
		}
		if d.binary && (!d.source || p.name != p.source) {
			out = append(out, pkgKey{e, p.name, p.evr})
		}
	}
	return out
}

// modular reports a version built in an rpm module: its release has .module.
func modular(version string) bool { return strings.Contains(version, ".module") }

// distroPackages prepares a host's or an image's packages. reason is why some
// of the distribution's cannot be looked up, and others names the ones from
// vendors that nothing covers.
func distroPackages(d distroSource, apps []proto.InstalledApp) (out []distroPackage, reason, others string) {
	if !d.rpm {
		for _, app := range debKernelsThatCount(apps, "") {
			if app.Name == "" || app.Version == "" || kernelBuildOnly(app) {
				continue
			}
			source, version := scanSource(app)
			out = append(out, distroPackage{name: app.Name, version: app.Version, evr: app.Version, source: source, sourceEVR: version})
		}
		return out, "", ""
	}
	// rpm does not record the epoch of the source package, and one built from
	// it can have its own: perl is 4:5.32.1, perl-Errno from the same source
	// 0:1.30. The one that kept the source's version kept its epoch.
	epochs := map[string]string{}
	for _, app := range apps {
		e, v, r := rpmver.Split(app.Version)
		if app.Epoch != "" {
			e = app.Epoch
		}
		if _, sv, sr := rpmver.Split(app.SourceVersion); app.Source != "" && sv == v && sr == r {
			epochs[app.Source+"\x00"+v+"-"+r] = e
		}
	}
	// Oracle builds EPEL's packages again, and signs them as its own.
	oracleEPEL := d.oracleEPEL != "" && slices.ContainsFunc(apps, func(a proto.InstalledApp) bool { return strings.HasPrefix(a.Name, "oracle-epel-release-") })
	unknown := 0
	vendors := map[string][]string{}
	for _, app := range apps {
		if app.Name == "" || app.Version == "" || rpmKernelBuildOnly(app.Name, app.Source) {
			continue
		}
		epel := ""
		switch vendor := strings.ToLower(app.Publisher); {
		case d.epel != "" && strings.HasPrefix(vendor, fedoraVendor):
			epel = d.epel
		case d.release == "": // nothing covers its own, which is said once
			continue
		case vendor != "" && !pkgdb.DistributionVendor(vendor) && (d.vendor == "" || !strings.HasPrefix(vendor, d.vendor)):
			if v := cleanLabel(app.Publisher, 60); !slices.Contains(vendors[v], app.Name) {
				vendors[v] = append(vendors[v], app.Name)
			}
			continue
		}
		if modular(app.Version) && app.Module == "" {
			unknown++
			continue
		}
		e, v, r := rpmver.Split(app.Version)
		if app.Epoch != "" {
			e = app.Epoch
		}
		p := distroPackage{name: app.Name, version: app.Version, evr: joinEVR(e, v, r), source: app.Name, module: app.Module, epel: epel}
		if oracleEPEL {
			p.orEPEL = d.oracleEPEL
		}
		p.sourceEVR = p.evr
		if app.Source != "" && app.SourceVersion != "" {
			_, sv, sr := rpmver.Split(app.SourceVersion)
			if known, ok := epochs[app.Source+"\x00"+sv+"-"+sr]; ok {
				e = known
			}
			p.source, p.sourceEVR = app.Source, joinEVR(e, sv, sr)
		}
		out = append(out, p)
	}
	if unknown > 0 {
		reason = fmt.Sprintf("%d of its packages are from module streams, which agents before 1.13.0 do not name, so they are not matched.", unknown)
	}
	return out, reason, otherVendors(vendors)
}

// otherVendors is the sentence about packages that no source covers.
func otherVendors(vendors map[string][]string) string {
	if len(vendors) == 0 {
		return ""
	}
	total := 0
	names := slices.SortedFunc(maps.Keys(vendors), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(vendors[b]), len(vendors[a])), strings.Compare(a, b))
	})
	const shown = 3
	var parts []string
	for i, v := range names {
		packages := vendors[v]
		if total += len(packages); i >= shown {
			continue
		}
		slices.Sort(packages)
		list := strings.Join(packages[:min(len(packages), shown)], ", ")
		if more := len(packages) - shown; more > 0 {
			list += fmt.Sprintf(" and %d more", more)
		}
		parts = append(parts, v+" ("+list+")")
	}
	if more := len(names) - shown; more > 0 {
		parts = append(parts, fmt.Sprintf("%d more", more))
	}
	are := "packages are"
	if total == 1 {
		are = "package is"
	}
	return fmt.Sprintf("%d installed %s not matched, because no source covers the vendor: %s.", total, are, strings.Join(parts, ", "))
}

// epelUnmatched is why packages from EPEL were not looked up, "" when they
// were or there are none.
func epelUnmatched(packages []distroPackage, covered map[string]bool) string {
	n := 0
	for _, p := range packages {
		if p.epel != "" && !covered[p.epel] || p.orEPEL != "" && !covered[p.orEPEL] {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return "Its packages from EPEL are not matched yet: Fedora's advisories have not been fetched so far. The first time takes some minutes."
}

func joinEVR(epoch, version, release string) string {
	if release != "" {
		version += "-" + release
	}
	if epoch != "" && epoch != "0" {
		version = epoch + ":" + version
	}
	return version
}

// rpmKernelBuildOnly is kernelBuildOnly for rpm distributions: of what is
// built from the kernel's source, only the kernel itself is looked up.
func rpmKernelBuildOnly(name, source string) bool {
	return rpmKernelSourceRe.MatchString(source) && !rpmKernelRe.MatchString(name)
}

var (
	rpmKernelSourceRe = regexp.MustCompile(`^kernel[0-9.]*(-(rt|64k|uek|default|default-base|azure|source|source-rt|source-azure|syms|headers|tools))?$`)
	rpmKernelRe       = regexp.MustCompile(`^kernel[0-9.]*(-(rt|64k|rt-64k|uek|default|default-base|azure))?(-core)?$`)
)

// runningKernelOnly drops the kernels an rpm host keeps installed beside the
// one it runs: the older ones stay for a way back, and a newer one does not
// help before a restart. Without a match the newest counts.
func runningKernelOnly(packages []distroPackage, running string) []distroPackage {
	isKernel := func(p distroPackage) bool { return rpmKernelRe.MatchString(p.name) }
	runs := func(p distroPackage) bool {
		_, v, r := rpmver.Split(p.evr)
		vr := v + "-" + r
		// SUSE's is 6.4.0-150600.23.7-default for 6.4.0-150600.23.7.3.
		base := running
		if i := strings.LastIndexByte(running, '-'); i > strings.IndexByte(running, '-') {
			base = running[:i]
		}
		return strings.HasPrefix(running, vr+".") || running == vr || strings.HasPrefix(vr+".", base+".")
	}
	found := running != "" && slices.ContainsFunc(packages, func(p distroPackage) bool { return isKernel(p) && runs(p) })
	newest := map[string]string{}
	for _, p := range packages {
		if v, ok := newest[p.name]; isKernel(p) && (!ok || rpmver.Compare(p.evr, v) > 0) {
			newest[p.name] = p.evr
		}
	}
	return slices.DeleteFunc(packages, func(p distroPackage) bool {
		return isKernel(p) && (found && !runs(p) || !found && p.evr != newest[p.name])
	})
}

// --- judging a match ---------------------------------------------------------

// appliesTo decides whether an advisory found for a package by key is about
// it, and names the first version with the fix. OSV compares versions, but not
// module streams: nodejs 18 is older than the fix for nodejs 20 without
// needing it.
func (p distroPackage) appliesTo(d store.VulnDetail, key pkgKey) (fixed string, ok bool) {
	if len(d.CVEIDs) == 0 && distroBugfixRe.MatchString(d.VulnID) {
		return "", false
	}
	if len(d.Affected) == 0 { // its details could not be fetched
		return "", !modular(key.version)
	}
	listed := false
	for _, a := range d.Affected {
		if a.Ecosystem != key.ecosystem || a.Name != key.name {
			continue
		}
		listed = true
		if a.Fixed == "" {
			ok = true
			continue
		}
		if modular(a.Fixed) != modular(key.version) || modular(a.Fixed) && !sameStream(p.module, key.version, a) {
			continue
		}
		if osv.DistributionAdvisory(d.VulnID) && !strings.HasPrefix(d.VulnID, "CGA-") && rpmver.Compare(key.version, a.Fixed) >= 0 {
			continue
		}
		if ok = true; fixed == "" || rpmver.Compare(a.Fixed, fixed) < 0 {
			fixed = strings.TrimPrefix(a.Fixed, "0:")
		}
	}
	return fixed, ok || !listed
}

// oncePerFlaw is what tells the findings on one package apart. Wolfi and
// Chainguard file each flaw once per processor architecture, and which one a
// package was built for is not reported.
func oncePerFlaw(id string, d store.VulnDetail) string {
	if !strings.HasPrefix(id, "CGA-") || len(d.CVEIDs) == 0 {
		return id
	}
	return "CGA " + strings.Join(slices.Sorted(slices.Values(d.CVEIDs)), " ")
}

// distroBugfixRe are advisories of updates that are not about security, unless
// they name a CVE.
var distroBugfixRe = regexp.MustCompile(`^(RH[BE]A-|AL[BE]A-|(open)?SUSE-[RFO]U-)`)

func sameStream(module, version string, a store.VulnAffected) bool {
	if len(a.Modules) > 0 {
		return slices.Contains(a.Modules, module)
	}
	// A few advisories do not name the stream. Streams of one module differ in
	// the upstream version.
	_, v, _ := rpmver.Split(version)
	_, f, _ := rpmver.Split(a.Fixed)
	v, _, _ = strings.Cut(v, ".")
	f, _, _ = strings.Cut(f, ".")
	return v == f
}

// --- Red Hat's extended-support streams --------------------------------------

var rhelMinorBuildRe = regexp.MustCompile(`\.el([0-9]{1,2})_([0-9]{1,2})(\.|\+|$)`)

// rhelStreams are the ecosystems of the streams that keep getting fixes for
// the minor release a package was built for, after the main one has moved on.
func rhelStreams(major, evr string) []string {
	m := rhelMinorBuildRe.FindStringSubmatch(evr)
	if m == nil || m[1] != major {
		return nil
	}
	if n, _ := strconv.Atoi(major); n >= 10 {
		return []string{"Red Hat:enterprise_linux_eus:" + m[1] + "." + m[2]}
	}
	var out []string
	for _, stream := range []string{"rhel_eus", "rhel_e4s", "rhel_aus", "rhel_tus"} {
		for _, repo := range []string{"baseos", "appstream"} {
			out = append(out, "Red Hat:"+stream+":"+m[1]+"."+m[2]+"::"+repo)
		}
	}
	return out
}

// streamFixes are the CVEs that a package on an extended-support stream has
// the fix of, with the advisory that brought it. The fix has a lower version
// than the main stream's, so the main stream's advisory still matches.
type streamFixes map[pkgKey]map[string]string // by the main stream's key

func (f streamFixes) reason(key pkgKey, d store.VulnDetail) string {
	have := f[key]
	if len(have) == 0 || len(d.CVEIDs) == 0 {
		return ""
	}
	by := ""
	for _, cve := range d.CVEIDs {
		if have[cve] == "" {
			return ""
		}
		by = have[cve]
	}
	return "Red Hat: fixed by " + by + " for this minor release"
}

// rhelStreamFixes looks the given packages up in the extended-support streams.
// details fetches advisories it has not seen.
func rhelStreamFixes(ctx context.Context, needs map[pkgKey]string, details func([]string) map[string]store.VulnDetail) (streamFixes, error) {
	type ask struct{ ecosystem, name string }
	asked := map[ask]bool{}
	var queries []osv.PackageQuery
	for key, major := range needs {
		for _, e := range rhelStreams(major, key.version) {
			if a := (ask{e, key.name}); !asked[a] {
				asked[a] = true
				queries = append(queries, osv.PackageQuery{Ecosystem: e, Name: key.name, Version: "0"})
			}
		}
	}
	if len(queries) == 0 {
		return nil, nil
	}
	found, err := osv.QueryBatch(ctx, queries)
	if err != nil {
		return nil, err
	}
	byAsk, seen := map[ask][]string{}, map[string]bool{}
	var ids []string
	for i, q := range queries {
		byAsk[ask{q.Ecosystem, q.Name}] = found[i]
		for _, id := range found[i] {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	known := details(ids)
	out := streamFixes{}
	for key, major := range needs {
		for _, e := range rhelStreams(major, key.version) {
			for _, id := range byAsk[ask{e, key.name}] {
				for _, a := range known[id].Affected {
					if a.Ecosystem != e || a.Name != key.name || a.Fixed == "" || modular(a.Fixed) != modular(key.version) ||
						rpmver.Compare(key.version, a.Fixed) < 0 {
						continue
					}
					if out[key] == nil {
						out[key] = map[string]string{}
					}
					for _, cve := range known[id].CVEIDs {
						out[key][cve] = id
					}
				}
			}
		}
	}
	return out, nil
}

// --- advisories the distributions publish themselves -------------------------

const (
	// feedTimeout bounds one source's advisories. Fedora's take minutes the
	// first time, some twenty seconds for each hundred.
	feedTimeout = 40 * time.Minute
	// feedWait is how long a scan waits for them. What takes longer is
	// matched by a scan of its own. A proxy in front of the console may cut a
	// request off after 100 seconds, and Scan now is one.
	feedWait = 60 * time.Second
	// feedOld is when advisories that could not be fetched again no longer
	// show what is known.
	feedOld = 7 * 24 * time.Hour
)

// refreshFeeds fetches the advisories the given ecosystems need, unless they
// are from the last day.
func (s *Server) refreshFeeds(ctx context.Context, ecosystems []string) {
	var waits []<-chan struct{}
	seen := map[string]bool{}
	for _, e := range ecosystems {
		for _, name := range rpmadv.Feeds(e) {
			if seen[name] {
				continue
			}
			seen[name] = true
			stale, err := s.rpmAdvisories.Stale(ctx, name)
			if err != nil {
				s.logger.Warn("reading stored advisories failed", "source", name, "error", err)
			}
			done := make(chan struct{})
			if running, busy := s.feedRefreshes.LoadOrStore(name, done); busy {
				waits = append(waits, running.(chan struct{}))
				continue
			}
			if !stale {
				s.feedRefreshes.Delete(name)
				close(done) // another scan may have found it meanwhile
				continue
			}
			waits = append(waits, done)
			go func() {
				rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), feedTimeout)
				defer cancel()
				started := time.Now()
				err := s.rpmAdvisories.Refresh(rctx, name)
				if err != nil {
					s.logger.Warn("refreshing a distribution's advisories failed", "source", name, "error", err)
				}
				s.feedRefreshes.Delete(name)
				close(done)
				if err == nil && time.Since(started) >= feedWait {
					s.requestVulnScan()
				}
			}()
		}
	}
	deadline := time.NewTimer(feedWait)
	defer deadline.Stop()
	for _, done := range waits {
		select {
		case <-done:
		case <-deadline.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

// feedFindings answers the queries that are not for OSV.
func (s *Server) feedFindings(keys []pkgKey) (map[pkgKey][]string, map[string]store.VulnDetail) {
	ids, details := map[pkgKey][]string{}, map[string]store.VulnDetail{}
	none := ""
	for _, k := range keys {
		for _, f := range s.rpmAdvisories.Lookup(k.ecosystem, k.name, k.version) {
			if !slices.Contains(ids[k], f.ID) {
				ids[k] = append(ids[k], f.ID)
			}
			d, ok := details[f.ID]
			if !ok {
				d = store.VulnDetail{VulnID: f.ID, Severity: f.Severity, Summary: f.Summary, CVEIDs: f.CVEIDs, UbuntuPriority: &none}
			}
			a := store.VulnAffected{Ecosystem: k.ecosystem, Name: k.name, Fixed: f.Fixed}
			if f.Module != "" {
				a.Modules = []string{f.Module}
			}
			if !slices.ContainsFunc(d.Affected, func(x store.VulnAffected) bool {
				return x.Ecosystem == a.Ecosystem && x.Name == a.Name && x.Fixed == a.Fixed && slices.Equal(x.Modules, a.Modules)
			}) {
				d.Affected = append(d.Affected, a)
			}
			details[f.ID] = d
		}
	}
	return ids, details
}

// unknownKernelLine names a kernel of Oracle's own that no advisory is about.
func (s *Server) unknownKernelLine(d distroSource, packages []distroPackage) string {
	for _, p := range packages {
		if p.epel == "" && !s.rpmAdvisories.KernelLine(d.release, p.name, p.evr) {
			return "Its kernel " + p.version + " is not matched: Oracle's advisories have nothing about that version line."
		}
	}
	return ""
}

// feedNotes says which of the advisories a host or image needs are old.
func (s *Server) feedNotes(d distroSource, packages []distroPackage) string {
	notes := []string{}
	add := func(ecosystem string) {
		if n := s.feedNote(ecosystem); n != "" && !slices.Contains(notes, n) {
			notes = append(notes, n)
		}
	}
	add(d.release)
	for _, p := range packages {
		add(p.epel)
		add(p.orEPEL)
	}
	return strings.Join(notes, " ")
}

// feedNote says what is wrong with an ecosystem's advisories, "" for nothing.
func (s *Server) feedNote(ecosystem string) string {
	if !rpmadv.Has(ecosystem) || !s.rpmAdvisories.Loaded(ecosystem) {
		return ""
	}
	if at := s.rpmAdvisories.FetchedAt(ecosystem); time.Since(at) > feedOld {
		return "The advisories for " + ecosystemLabel(ecosystem) + " could not be updated since " + at.Format("2006-01-02") + ", so newer ones are missing."
	}
	return ""
}

func ecosystemLabel(ecosystem string) string {
	name, _, _ := strings.Cut(ecosystem, ":")
	return name
}

func epelAdvisory(id string) bool { return strings.HasPrefix(id, "FEDORA-EPEL-") }
