package agent

import (
	"archive/zip"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The parsers behind sbom.go: one per ecosystem, each reading only the
// manifest its ecosystem leaves on disk, never running anything.

// readManifest reads a small file whole, refusing one over the limit.
func (s *sbomScanner) readManifest(p string) ([]byte, error) {
	f, err := s.open(p, s.lim.MaxManifest)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.NewSectionReader(f, 0, f.Size()))
}

// --- npm ------------------------------------------------------------------

// npmPackageDir reports a package.json that is a package's own manifest
// inside node_modules (node_modules/x/package.json or
// node_modules/@scope/x/package.json), not a file deeper in its tree.
func npmPackageDir(p string) bool {
	dir := filepath.Dir(p)
	parent := filepath.Dir(dir)
	if filepath.Base(parent) == "node_modules" {
		return true
	}
	return strings.HasPrefix(filepath.Base(parent), "@") && filepath.Base(filepath.Dir(parent)) == "node_modules"
}

type npmManifest struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	License json.RawMessage `json:"license"`
}

func npmLicense(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.Type
	}
	return ""
}

func npmPURL(name, version string) string {
	ns, n := "", name
	if strings.HasPrefix(name, "@") {
		if i := strings.IndexByte(name, '/'); i > 0 {
			ns, n = name[:i], name[i+1:]
		}
	}
	if ns != "" {
		// The purl spec percent-encodes the scope's "@", which PathEscape
		// leaves alone.
		return "pkg:npm/%40" + url.PathEscape(ns[1:]) + "/" + url.PathEscape(n) + "@" + url.PathEscape(version)
	}
	return "pkg:npm/" + url.PathEscape(n) + "@" + url.PathEscape(version)
}

func (s *sbomScanner) npmPackage(p string) error {
	data, err := s.readManifest(p)
	if err != nil {
		return err
	}
	var m npmManifest
	if json.Unmarshal(data, &m) != nil {
		return nil // not every package.json is valid JSON; nothing to report
	}
	return s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemNPM, Name: m.Name, Version: m.Version,
		PURL: npmPURL(m.Name, m.Version), Path: filepath.Dir(p), Owner: s.npmOwner(p), License: npmLicense(m.License)})
}

// npmOwner is the project that carries a package: the directory above the
// outermost node_modules, or, for a global install with no project there
// (/usr/local/lib/node_modules/npm), the globally installed package.
func (s *sbomScanner) npmOwner(p string) string {
	if s.image != nil {
		return "" // the image is what gets replaced, not a project in it
	}
	sep := string(filepath.Separator)
	marker := sep + "node_modules" + sep
	i := strings.Index(p, marker)
	if i < 0 {
		return ""
	}
	project := p[:i]
	rest := strings.Split(p[i+len(marker):], sep)
	top := rest[0]
	if strings.HasPrefix(top, "@") && len(rest) > 1 {
		top += sep + rest[1]
	}
	key := project + "\x00" + top
	if o, ok := s.npmOwners[key]; ok {
		return o
	}
	owner := project
	if !s.hasFile(filepath.Join(project, "package.json")) {
		owner = filepath.Join(project, "node_modules", top)
	}
	s.npmOwners[key] = owner
	return owner
}

// npmLock reads a package-lock.json whose project has no node_modules
// installed: what it would install, which is what ships when the project
// is bundled. A project with node_modules is reported from the packages
// themselves instead, so nothing is counted twice.
func (s *sbomScanner) npmLock(p string) error {
	if !s.lockIsInventory(p) {
		return nil
	}
	data, err := s.readManifest(p)
	if err != nil {
		return err
	}
	var lock struct {
		Packages map[string]struct {
			// Name is there when the folder's name is an alias.
			Name    string `json:"name"`
			Version string `json:"version"`
			License string `json:"license"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmLockV1 `json:"dependencies"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return nil
	}
	if len(lock.Packages) > 0 {
		for key, pkg := range lock.Packages {
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 || pkg.Link {
				continue
			}
			name := pkg.Name
			if name == "" {
				name = key[i+len("node_modules/"):]
			}
			if err := s.addLocked(name, pkg.Version, pkg.License, p); err != nil {
				return err
			}
		}
		return nil
	}
	return s.npmLockV1(lock.Dependencies, p, 0)
}

type npmLockV1 struct {
	Version      string               `json:"version"`
	Dependencies map[string]npmLockV1 `json:"dependencies"`
}

func (s *sbomScanner) npmLockV1(deps map[string]npmLockV1, p string, depth int) error {
	if depth > 32 {
		return nil
	}
	for name, d := range deps {
		version := d.Version
		if real, ok := strings.CutPrefix(version, "npm:"); ok { // an alias
			name, version = npmDescriptor(real)
		}
		if err := s.addLocked(name, version, "", p); err != nil {
			return err
		}
		if err := s.npmLockV1(d.Dependencies, p, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// --- Python ---------------------------------------------------------------

// pythonHeaders reads the RFC 822 header block of METADATA or PKG-INFO.
func pythonHeaders(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if _, dup := out[k]; !dup {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

var pypiNormalize = regexp.MustCompile(`[-_.]+`)

// pypiName is the PEP 503 normalized name, which is how OSV and purl name
// a Python package.
func pypiName(n string) string {
	return strings.ToLower(pypiNormalize.ReplaceAllString(n, "-"))
}

func (s *sbomScanner) pythonDistInfo(dir string) error {
	return s.pythonMetadata(filepath.Join(dir, "METADATA"), dir)
}

func (s *sbomScanner) pythonEggInfo(file, at string) error {
	return s.pythonMetadata(file, at)
}

func (s *sbomScanner) pythonMetadata(file, at string) error {
	data, err := s.readManifest(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	h := pythonHeaders(data)
	name := pypiName(h["name"])
	lic := h["license-expression"]
	if lic == "" && len(h["license"]) <= 64 && !strings.EqualFold(h["license"], "UNKNOWN") {
		lic = h["license"]
	}
	return s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemPyPI, Name: name, Version: h["version"],
		PURL: "pkg:pypi/" + url.PathEscape(name) + "@" + url.PathEscape(h["version"]), Path: at,
		Owner: pythonEnvironment(at), License: lic})
}

// pythonEnvironment is the environment a package is installed in: the
// virtualenv or Python installation above site-packages.
func pythonEnvironment(p string) string {
	dir := filepath.Dir(p)
	base := strings.ToLower(filepath.Base(dir))
	if base != "site-packages" && base != "dist-packages" {
		return dir
	}
	env := filepath.Dir(dir) // lib/python3.12, or Lib on Windows
	if strings.HasPrefix(strings.ToLower(filepath.Base(env)), "python") {
		env = filepath.Dir(env)
	}
	if b := strings.ToLower(filepath.Base(env)); b == "lib" || b == "lib64" {
		env = filepath.Dir(env)
	}
	return env
}

// --- Java -----------------------------------------------------------------

func (s *sbomScanner) javaArchiveFile(p string) error {
	f, err := s.open(p, s.lim.MaxArchive)
	if err != nil {
		return err
	}
	defer f.Close()
	s.nestedRead = 0
	return s.javaArchive(f, f.Size(), p, "", filepath.Base(p), 0)
}

// javaArchive reports what one archive says it contains: every Maven
// pom.properties in it (a fat or shaded jar carries one per bundled
// library), else what its manifest or file name says it is; then the
// archives inside it, to the depth limit.
func (s *sbomScanner) javaArchive(ra io.ReaderAt, size int64, display, owner, fileName string, depth int) error {
	zr, err := openZip(ra, size)
	if err != nil {
		return fmt.Errorf("%s: %w", display, err)
	}
	found := 0
	var manifest *zip.File
	var nested []*zip.File
	for _, f := range zr.File {
		lname := strings.ToLower(f.Name)
		switch {
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			props, err := s.zipText(f)
			if err != nil {
				continue
			}
			kv := javaProperties(props)
			if kv["artifactId"] == "" || kv["version"] == "" {
				continue
			}
			found++
			if err := s.add(mavenComponent(kv["groupId"], kv["artifactId"], kv["version"], display, owner)); err != nil {
				return err
			}
		case f.Name == "META-INF/MANIFEST.MF":
			manifest = f
		case strings.HasSuffix(lname, ".jar") || strings.HasSuffix(lname, ".war") || strings.HasSuffix(lname, ".ear"):
			nested = append(nested, f)
		}
	}
	if found == 0 {
		var mf map[string]string
		if manifest != nil {
			if text, err := s.zipText(manifest); err == nil {
				mf = javaManifest(text)
			}
		}
		group, artifact, version := javaIdentity(mf, fileName)
		if artifact != "" && version != "" {
			if err := s.add(mavenComponent(group, artifact, version, display, owner)); err != nil {
				return err
			}
		}
	}
	if depth >= s.lim.MaxDepth {
		return nil
	}
	childOwner := owner
	if childOwner == "" {
		childOwner = display
	}
	for _, f := range nested {
		if f.UncompressedSize64 > uint64(s.lim.MaxNested) || s.nestedRead+int64(f.UncompressedSize64) > s.lim.MaxNestedTotal {
			s.fail(fmt.Errorf("%s!/%s: nested archive over the size limit, skipped", display, f.Name))
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, s.lim.MaxNested+1))
		rc.Close()
		if err != nil {
			continue
		}
		s.nestedRead += int64(len(data))
		if err := s.javaArchive(bytes.NewReader(data), int64(len(data)), display+"!/"+f.Name, childOwner, path.Base(f.Name), depth+1); err != nil {
			if err == errSBOMStop {
				return err
			}
			s.fail(err)
		}
	}
	return nil
}

// maxZipDirectory bounds the list of files at the end of an archive, which is
// held in memory whole. The largest applications have a few megabytes of it.
const maxZipDirectory = 16 << 20

func openZip(ra io.ReaderAt, size int64) (*zip.Reader, error) {
	meter := &readMeter{ReaderAt: ra, left: maxZipDirectory}
	zr, err := zip.NewReader(meter, size)
	meter.left = math.MaxInt64
	return zr, err
}

// readMeter fails once more than its allowance has been read.
type readMeter struct {
	io.ReaderAt
	left int64
}

func (m *readMeter) ReadAt(p []byte, off int64) (int, error) {
	if m.left -= int64(len(p)); m.left < 0 {
		return 0, errors.New("the archive's list of files is too long")
	}
	return m.ReaderAt.ReadAt(p, off)
}

func (s *sbomScanner) zipText(f *zip.File) (string, error) {
	if f.UncompressedSize64 > uint64(s.lim.MaxManifest) {
		return "", fmt.Errorf("too large")
	}
	rc, err := f.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, s.lim.MaxManifest))
	return string(data), err
}

func mavenComponent(group, artifact, version, display, owner string) proto.SBOMComponent {
	c := proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemMaven, Name: artifact, Version: version, Path: display, Owner: owner}
	if group != "" {
		c.Name = group + ":" + artifact
		c.PURL = "pkg:maven/" + url.PathEscape(group) + "/" + url.PathEscape(artifact) + "@" + url.PathEscape(version)
	}
	return c
}

// javaProperties parses a .properties file's simple key=value lines.
func javaProperties(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// javaManifest parses MANIFEST.MF, joining continuation lines.
func javaManifest(text string) map[string]string {
	out := map[string]string{}
	var key string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, " ") && key != "" {
			out[key] += strings.TrimPrefix(line, " ")
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			key = ""
			continue
		}
		key = strings.TrimSpace(k)
		if _, dup := out[key]; dup {
			key = ""
			continue
		}
		out[key] = strings.TrimSpace(v)
	}
	return out
}

var jarFileVersion = regexp.MustCompile(`^(.+?)-(\d+(?:\.\d+)*(?:[.-][A-Za-z0-9]+)*)\.(?:jar|war|ear)$`)

// javaIdentity is what an archive without Maven metadata says it is: an
// OSGi bundle's symbolic name, the manifest's implementation title, or
// failing both, its file name (log4j-core-2.14.1.jar).
func javaIdentity(mf map[string]string, fileName string) (group, artifact, version string) {
	version = mf["Bundle-Version"]
	if v := mf["Implementation-Version"]; v != "" {
		version = v
	}
	group = mf["Implementation-Vendor-Id"]
	if sym := strings.TrimSpace(strings.SplitN(mf["Bundle-SymbolicName"], ";", 2)[0]); sym != "" {
		artifact = sym
	} else {
		artifact = mf["Implementation-Title"]
	}
	if m := jarFileVersion.FindStringSubmatch(strings.ToLower(fileName)); m != nil {
		// The file name is how most unpacked application servers name a
		// library, and its artifact is the Maven artifactId; the manifest's
		// title is often prose.
		if artifact == "" || strings.ContainsAny(artifact, " ") {
			artifact = m[1]
		}
		if version == "" {
			version = m[2]
		}
	}
	if strings.ContainsAny(artifact, " /") {
		artifact = ""
	}
	return group, artifact, version
}

// --- Go and Rust programs --------------------------------------------------

// sbomMaybeExecutable is a cheap pre-filter before opening a file: an
// executable bit on Unix, .exe on Windows.
func sbomMaybeExecutable(lowerName string, d fs.DirEntry) bool {
	if runtime.GOOS == "windows" {
		return strings.HasSuffix(lowerName, ".exe")
	}
	return sbomExecBit(d)
}

func sbomExecBit(d fs.DirEntry) bool {
	info, err := d.Info()
	return err == nil && info.Mode().Perm()&0o111 != 0
}

var binaryMagics = [][]byte{
	{0x7f, 'E', 'L', 'F'},
	{0xcf, 0xfa, 0xed, 0xfe}, {0xce, 0xfa, 0xed, 0xfe}, {0xfe, 0xed, 0xfa, 0xcf}, {0xfe, 0xed, 0xfa, 0xce},
	{'M', 'Z'},
	machoFatMagic,
}

// machoFatMagic starts a macOS universal binary (and a Java class file, which
// then fails to parse as one).
var machoFatMagic = []byte{0xca, 0xfe, 0xba, 0xbe}

// binary reads the dependency lists compiled into one executable.
func (s *sbomScanner) binary(p string, d fs.DirEntry) (err error) {
	// The debug/* packages are not hardened against crafted files, and a
	// scan reads files anybody on the endpoint may have written. A panic
	// here would take the whole agent down.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s: malformed executable, skipped", p)
		}
	}()
	info, err := d.Info()
	if err != nil || info.Size() < 1024 || s.image == nil && info.Size() > s.lim.MaxBinary {
		return nil
	}
	if s.image != nil && !isBinary(s.image.peek()) {
		return nil // before the whole file is set aside for a script
	}
	f, err := s.open(p, s.lim.MaxBinary)
	if err != nil {
		if s.image != nil {
			return err
		}
		return nil // unreadable executables are routine; not worth a note
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err = f.ReadAt(head, 0); err != nil || !isBinary(head) {
		return nil
	}
	if err := s.rustBinary(f, p, head); err != nil {
		return err
	}
	return s.goBinary(f, p)
}

func isBinary(head []byte) bool {
	return slices.ContainsFunc(binaryMagics, func(m []byte) bool { return bytes.HasPrefix(head, m) })
}

func (s *sbomScanner) goBinary(f io.ReaderAt, p string) error {
	bi, err := buildinfo.Read(f)
	if err != nil {
		return nil // not a Go binary
	}
	owner := filepath.Base(p)
	if v := strings.TrimPrefix(bi.GoVersion, "go"); v != "" {
		// The standard library is a component too, and the one most Go
		// advisories are filed against; OSV calls it "stdlib".
		if i := strings.IndexAny(v, " +"); i > 0 {
			v = v[:i]
		}
		if err := s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemGo, Name: "stdlib", Version: v,
			PURL: "pkg:golang/stdlib@" + url.PathEscape(v), Path: p, Owner: owner}); err != nil {
			return err
		}
	}
	if m := bi.Main; m.Path != "" && m.Version != "" && m.Version != "(devel)" {
		if err := s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemGo, Name: m.Path, Version: m.Version,
			PURL: goPURL(m.Path, m.Version), Path: p, Owner: owner, Kind: "application"}); err != nil {
			return err
		}
	}
	for _, dep := range bi.Deps {
		mod := dep
		if dep.Replace != nil {
			mod = dep.Replace
		}
		if mod.Version == "" || mod.Version == "(devel)" {
			continue
		}
		if err := s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemGo, Name: mod.Path, Version: mod.Version,
			PURL: goPURL(mod.Path, mod.Version), Path: p, Owner: owner}); err != nil {
			return err
		}
	}
	return nil
}

func goPURL(module, version string) string {
	parts := strings.Split(module, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return "pkg:golang/" + strings.Join(parts, "/") + "@" + url.PathEscape(version)
}

// --- .NET -----------------------------------------------------------------

// dotnetDeps reads an application's *.deps.json: every NuGet package the
// build resolved, whether or not its assembly sits beside it.
func (s *sbomScanner) dotnetDeps(p string) error {
	data, err := s.readManifest(p)
	if err != nil {
		return err
	}
	var deps struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if json.Unmarshal(data, &deps) != nil {
		return nil
	}
	owner := strings.TrimSuffix(filepath.Base(p), ".deps.json")
	for key, lib := range deps.Libraries {
		if lib.Type != "package" {
			continue
		}
		i := strings.LastIndexByte(key, '/')
		if i <= 0 {
			continue
		}
		name, version := key[:i], key[i+1:]
		if err := s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemNuGet, Name: name, Version: version,
			PURL: "pkg:nuget/" + url.PathEscape(name) + "@" + url.PathEscape(version), Path: p, Owner: owner}); err != nil {
			return err
		}
	}
	return nil
}

// --- Ruby -----------------------------------------------------------------

var (
	gemspecName    = regexp.MustCompile(`\.name\s*=\s*["']([^"']+)["']`)
	gemspecVersion = regexp.MustCompile(`\.version\s*=\s*["']([^"']+)["']`)
	gemspecLicense = regexp.MustCompile(`\.licenses?\s*=\s*\[?\s*["']([^"']+)["']`)
	gemspecFile    = regexp.MustCompile(`^(.+)-(\d[^-]*)(?:-[a-z0-9_]+(?:-[a-z0-9_]+)*)?\.gemspec$`)
)

// rubyGemspec reads an installed gem's specification (a gem home's
// specifications/*.gemspec). It is Ruby source, so it is matched, not run.
func (s *sbomScanner) rubyGemspec(p string) error {
	data, err := s.readManifest(p)
	if err != nil {
		return err
	}
	var name, version, lic string
	if m := gemspecName.FindSubmatch(data); m != nil {
		name = string(m[1])
	}
	if m := gemspecVersion.FindSubmatch(data); m != nil {
		version = string(m[1])
	}
	if m := gemspecLicense.FindSubmatch(data); m != nil {
		lic = string(m[1])
	}
	if name == "" || version == "" {
		if m := gemspecFile.FindStringSubmatch(filepath.Base(p)); m != nil {
			name, version = m[1], m[2]
		}
	}
	return s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemRubyGems, Name: name, Version: version,
		PURL: "pkg:gem/" + url.PathEscape(name) + "@" + url.PathEscape(version), Path: p,
		Owner: gemHome(p), License: lic})
}

// gemHome is the directory gems are installed in, given the specification of
// an installed one, or "". The gems that come with Ruby have a directory of
// their own, specifications/default.
func gemHome(spec string) string {
	dir := filepath.Dir(spec)
	if filepath.Base(dir) == "default" {
		dir = filepath.Dir(dir)
	}
	if filepath.Base(dir) != "specifications" {
		return ""
	}
	return filepath.Dir(dir)
}
