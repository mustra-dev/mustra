package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The JavaScript lock files besides package-lock.json: yarn.lock in both its
// formats, and pnpm-lock.yaml. Each is written by its tool in one fixed
// layout, so it is read line by line; a YAML parser would hold a tree many
// times the file's size to answer the same question.

// lockIsInventory reports whether a lock file is the only record of its
// project's packages. With node_modules beside it they are reported from the
// packages themselves, and a lock inside node_modules belongs to a package
// already reported, so nothing is counted twice.
func lockIsInventory(p string) bool {
	if fi, err := os.Stat(filepath.Join(filepath.Dir(p), "node_modules")); err == nil && fi.IsDir() {
		return false
	}
	sep := string(filepath.Separator)
	return !strings.Contains(p, sep+"node_modules"+sep)
}

// npmName is a name npm would install; a damaged lock file yields others.
var npmName = regexp.MustCompile(`^(@[^/@\s]+/)?[^/@\s]+$`)

// addLocked reports a package a lock file names, once per project: a project
// that switched tools can hold two lock files.
func (s *sbomScanner) addLocked(name, version, license, p string) error {
	dir := filepath.Dir(p)
	key := "lock\x00" + dir + "\x00" + name + "\x00" + version
	if !npmName.MatchString(name) || version == "" || s.seen[key] {
		return nil
	}
	if err := s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemNPM, Name: name, Version: version,
		PURL: npmPURL(name, version), Path: p, Owner: dir, License: license}); err != nil {
		return err
	}
	s.seen[key] = true
	return nil
}

// npmDescriptor splits name@range, where the name may be scoped.
func npmDescriptor(d string) (name, rng string) {
	if d == "" {
		return "", ""
	}
	i := strings.IndexByte(d[1:], '@')
	if i < 0 {
		return d, ""
	}
	return d[:i+1], d[i+2:]
}

// localPackage reports a range that points into the project itself rather
// than at something installed into it.
func localPackage(rng string) bool {
	for _, p := range []string{"workspace:", "link:", "portal:", "file:"} {
		if strings.HasPrefix(rng, p) {
			return true
		}
	}
	return false
}

func eachLine(data []byte, f func(line string) error) error {
	for line := range strings.Lines(string(data)) {
		if err := f(strings.TrimRight(line, "\r\n")); err != nil {
			return err
		}
	}
	return nil
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// yarnLock reads yarn.lock. The classic format (v1) names a package only in
// the entry's key, as the ranges that asked for it; from Yarn 2 ("berry") the
// entry's resolution says what was installed, whatever it was asked for as.
func (s *sbomScanner) yarnLock(p string) error {
	if !lockIsInventory(p) {
		return nil
	}
	data, err := s.readManifest(p)
	if err != nil {
		return err
	}
	berry := false
	var key, version, resolution string
	flush := func() error {
		name := ""
		if berry {
			n, ref := npmDescriptor(resolution)
			if !localPackage(ref) {
				name = n
			}
		} else {
			name = yarnClassicName(key)
		}
		v := version
		key, version, resolution = "", "", ""
		return s.addLocked(name, v, "", p)
	}
	err = eachLine(data, func(line string) error {
		switch {
		case line == "" || line[0] == '#':
		case line[0] != ' ':
			if err := flush(); err != nil {
				return err
			}
			key = strings.TrimSuffix(line, ":")
			berry = berry || key == "__metadata"
		// Exactly two spaces: deeper lines are the entry's dependencies,
		// one of which may well be called "version".
		case berry && strings.HasPrefix(line, "  version: "):
			version = unquoteYAML(line[len("  version: "):])
		case berry && strings.HasPrefix(line, "  resolution: "):
			resolution = unquoteYAML(line[len("  resolution: "):])
		case !berry && strings.HasPrefix(line, "  version "):
			version = unquoteYAML(line[len("  version "):])
		}
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// yarnClassicName is the package a classic entry installs: the name of its
// first range, or, for an alias (new-name@npm:real-name@^1.0.0), the real one.
func yarnClassicName(key string) string {
	first, _, _ := strings.Cut(key, ", ")
	name, rng := npmDescriptor(unquoteYAML(first))
	if localPackage(rng) || rng == "" {
		return ""
	}
	if real, ok := strings.CutPrefix(rng, "npm:"); ok && strings.Contains(strings.TrimPrefix(real, "@"), "@") {
		name, _ = npmDescriptor(real)
	}
	return name
}

// pnpmLock reads the packages section of pnpm-lock.yaml. Its keys carry the
// name and version, in a way that changed with the format:
//
//	/@babel/core/7.12.3_peer@1.0.0      5.x
//	/@babel/core@7.12.3(peer@1.0.0)     6.x
//	@babel/core@7.12.3                  9.x
//
// A package from elsewhere than the registry has a key that is its address,
// and name and version as fields. The file can hold several documents.
func (s *sbomScanner) pnpmLock(p string) error {
	if !lockIsInventory(p) {
		return nil
	}
	data, err := s.readManifest(p)
	if err != nil {
		return err
	}
	inPackages := false
	var name, version string
	flush := func() error {
		n, v := name, version
		name, version = "", ""
		if v == "" || v[0] < '0' || v[0] > '9' {
			return nil
		}
		return s.addLocked(n, v, "", p)
	}
	err = eachLine(data, func(line string) error {
		switch {
		case strings.TrimSpace(line) == "" || line[0] == '#':
		case line[0] != ' ':
			inPackages = line == "packages:"
			return flush()
		case !inPackages:
		case !strings.HasPrefix(line, "   "):
			if err := flush(); err != nil {
				return err
			}
			key, _, ok := strings.Cut(line, ": ") // an entry with an inline value
			if !ok {
				key = strings.TrimSuffix(line, ":")
			}
			name, version = pnpmKey(unquoteYAML(key))
		case strings.HasPrefix(line, "    name: "):
			name = unquoteYAML(line[len("    name: "):])
		case strings.HasPrefix(line, "    version: "):
			version = unquoteYAML(line[len("    version: "):])
		}
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

func pnpmKey(key string) (name, version string) {
	if localPackage(key) {
		return "", ""
	}
	key, _, _ = strings.Cut(key, "(")
	key = strings.TrimPrefix(key, "/")
	scope := ""
	if strings.HasPrefix(key, "@") {
		i := strings.IndexByte(key, '/')
		if i < 0 {
			return "", ""
		}
		scope, key = key[:i+1], key[i+1:]
	}
	i := strings.IndexAny(key, "/@")
	if i <= 0 {
		return "", ""
	}
	if localPackage(key[i+1:]) {
		return "", ""
	}
	version, _, _ = strings.Cut(key[i+1:], "_")
	return scope + key[:i], version
}

// yarnUnplugged reports a project's .yarn/unplugged folder, where Yarn
// unpacks the few packages that cannot run from its archives. The project's
// yarn.lock, read in the absence of node_modules, already names them.
func yarnUnplugged(dir string) bool {
	yarn := filepath.Dir(dir)
	if filepath.Base(yarn) != ".yarn" {
		return false
	}
	lock := filepath.Join(filepath.Dir(yarn), "yarn.lock")
	_, err := os.Stat(lock)
	return err == nil && lockIsInventory(lock)
}
