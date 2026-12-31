package server

import (
	"regexp"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/store"
)

// The version that fixes a finding. One advisory names many: one for each
// release of a distribution, and one for each major version of a library that
// got the fix. Only that of the endpoint's own release, or the next one up from
// the version installed, says what to update to.

// osFix is the first version of a source package with the fix in a release of
// Debian, Ubuntu or Alpine, or "" when that has none.
func osFix(d store.VulnDetail, release, source, version string) string {
	if release == "" {
		return ""
	}
	fix := ""
	// Ubuntu names its long-term releases "Ubuntu:24.04:LTS", and what only
	// subscribers get "Ubuntu:Pro:24.04:LTS": better than saying there is none.
	for _, name := range []string{release, strings.Replace(release, "Ubuntu:", "Ubuntu:Pro:", 1)} {
		for _, a := range d.Affected {
			if a.Name != source || a.Fixed == "" || a.Ecosystem != name && !strings.HasPrefix(a.Ecosystem, name+":") {
				continue
			}
			if fix == "" || nearerFix(a.Fixed, fix, version, debsec.Compare) {
				fix = a.Fixed
			}
		}
		if fix != "" {
			break
		}
	}
	return fix
}

// componentFix is the lowest version of a library above the installed one that
// has the fix, or "" when there is none.
func componentFix(d store.VulnDetail, ecosystem, name, version string) string {
	fix := ""
	for _, a := range d.Affected {
		if a.Fixed == "" || a.Ecosystem != ecosystem && !strings.HasPrefix(a.Ecosystem, ecosystem+":") || !sameComponent(ecosystem, a.Name, name) {
			continue
		}
		if compareComponentVersions(a.Fixed, version) > 0 && (fix == "" || compareComponentVersions(a.Fixed, fix) < 0) {
			fix = a.Fixed
		}
	}
	return fix
}

// nearerFix prefers the lowest version above the installed one.
func nearerFix(a, b, installed string, compare func(a, b string) int) bool {
	if above := compare(a, installed) > 0; above != (compare(b, installed) > 0) {
		return above
	}
	return compare(a, b) < 0
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// sameComponent compares names the way the ecosystem does: PyPI's
// "Flask_Login" is "flask-login".
func sameComponent(ecosystem, a, b string) bool {
	if ecosystem == "PyPI" {
		a, b = pypiSeparators.ReplaceAllString(a, "-"), pypiSeparators.ReplaceAllString(b, "-")
	}
	return strings.EqualFold(a, b)
}

// addFixes adds a finding's fixed versions to those of the same flaw elsewhere:
// each release that is affected has its own.
func addFixes(have, more string) string {
	list := strings.Split(have, ", ")
	for _, v := range strings.Split(more, ", ") {
		if v != "" && !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return strings.TrimPrefix(strings.Join(list, ", "), ", ")
}
