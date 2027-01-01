package agent

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/pkgdb"
	"github.com/mustra-dev/mustra/internal/proto"
)

// What is installed in the images of the host's running containers: the
// distribution's packages from their database, and the language packages the
// scan of the host's own disk recognises (sbom.go).
//
// An image is read through its engine's API, as the filesystem of one of its
// running containers in a tar stream (GET /containers/{id}/export). That is
// the same for every storage driver and engine, leaves the engine to put the
// layers together, and is read-only. The other export, of the image itself,
// has Docker write every layer to a temporary folder first.
//
// Whatever is in an image is somebody else's input. Names in the archive are
// only labels: nothing is written under them and no link is followed. The
// stream is bounded in time, bytes and entries, files are held in memory or,
// when large, in one unnamed temporary file, and nothing is run.

const (
	// sbomImageBudget is kept back from the host's scan when an image has
	// not been read yet, so a disk that takes all of the time cannot keep
	// images from ever being read.
	sbomImageBudget = 5 * time.Minute
	// userImageBudget is all the time users' own engines get, after the
	// host's.
	userImageBudget = time.Minute

	maxHostImages = 200
	maxUserImages = 30

	// How much of the report images may take, and users' own images of that.
	// With the host's own components (sbomLimits.MaxReportBytes) it stays
	// under the broker's 8 MB.
	maxImageReport     = 2 << 20
	maxUserImageReport = 512 << 10
	maxImageCache      = 16 << 20

	// maxOwnedFiles bounds what is remembered of packages' file lists.
	maxOwnedFiles = 1_000_000

	// imageCacheFormat changes when images should be read again because the
	// agent recognises more in them.
	imageCacheFormat = 4
)

// imageLimits bounds the reading of one image.
type imageLimits struct {
	Time       time.Duration
	Bytes      int64 // of the archive
	Entries    int
	Packages   int   // the distribution's, and as many of the languages'
	MaxDB      int64 // a package database, held in memory
	MaxMemory  int64 // a file larger than this goes to the temporary file
	MaxPending int64 // lock files kept until the end
	Files      sbomLimits
}

var (
	hostImageLimits = imageLimits{Time: 4 * time.Minute, Bytes: 20 << 30, Entries: 2_000_000, Packages: 10_000,
		MaxDB: 128 << 20, MaxMemory: 32 << 20, MaxPending: 32 << 20,
		Files: sbomLimits{MaxComponents: 10_000, MaxManifest: 4 << 20, MaxArchive: 512 << 20, MaxNested: 32 << 20,
			MaxNestedTotal: 128 << 20, MaxDepth: 3, MaxBinary: 512 << 20}}
	userImageLimits = imageLimits{Time: 30 * time.Second, Bytes: 4 << 30, Entries: 500_000, Packages: 3_000,
		MaxDB: 32 << 20, MaxMemory: 16 << 20, MaxPending: 8 << 20,
		Files: sbomLimits{MaxComponents: 3_000, MaxManifest: 1 << 20, MaxArchive: 128 << 20, MaxNested: 16 << 20,
			MaxNestedTotal: 32 << 20, MaxDepth: 2, MaxBinary: 128 << 20}}
)

// --- which images, and what is known of them --------------------------------

// imageScanner reads images for the component scan and remembers what it
// found, so an image is read once however often the scan runs.
type imageScanner struct {
	engines func() (host, users []containerEngine)
	dir     string // the agent's own, for the results and the temporary file
	logger  *slog.Logger
}

// cachedImage is an image already read.
type cachedImage struct {
	Image proto.SBOMImage `json:"image"`
	// Container is set when the container the image was read from had changed
	// its software: the result is then only good while that one runs.
	Container string `json:"container,omitempty"`
	// Retry: something that may go better next time stopped the reading.
	Retry bool `json:"retry,omitempty"`
}

type imageCache struct {
	Format int                    `json:"format"`
	Images map[string]cachedImage `json:"images"`
}

func (s *imageScanner) cacheFile() string { return filepath.Join(s.dir, "sbom-images.json") }

func (s *imageScanner) loadCache() map[string]cachedImage {
	var c imageCache
	f, err := os.Open(s.cacheFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	if json.NewDecoder(io.LimitReader(f, maxImageCache+1<<20)).Decode(&c) != nil || c.Format != imageCacheFormat {
		return nil
	}
	return c.Images
}

func (s *imageScanner) saveCache(work []*imageWork) {
	c := imageCache{Format: imageCacheFormat, Images: map[string]cachedImage{}}
	size := 0
	for _, w := range work {
		if w.done == nil {
			continue
		}
		raw, err := json.Marshal(w.done)
		if size += len(raw); err != nil || size > maxImageCache {
			break // the rest is read again next time
		}
		c.Images[w.key()] = *w.done
	}
	raw, err := json.Marshal(c)
	if err == nil {
		err = writeFileAtomic(s.cacheFile(), raw, 0o600)
	}
	if err != nil {
		s.logger.Warn("what was read from container images could not be kept; they will be read again", "error", err)
	}
}

// imageWork is one image some running container uses.
type imageWork struct {
	engine     containerEngine
	id         string // 64 hex digits
	ref        string // as the engine wrote it
	containers []engineContainer
	names      []string
	done       *cachedImage // nil until it has been read
}

// key keeps a user's engine from vouching for an image of the host's, or of
// another user's: an ID is only what the engine says it is.
func (w *imageWork) key() string {
	return w.engine.name + "\x00" + w.engine.user + "\x00" + w.id
}

var imageIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// plan lists the images of running containers, the host's first, with what is
// already known of each. An error without a list means the host's could not be
// listed; with one, that it is not all of them.
func (s *imageScanner) plan(ctx context.Context) ([]*imageWork, error) {
	cache := s.loadCache()
	host, users := s.engines()
	out := []*imageWork{}
	var remark error
	for i, e := range slices.Concat(host, users) {
		found, more, err := s.list(ctx, e)
		if more && e.user == "" {
			remark = fmt.Errorf("container images: more than %d are in use at %s; only that many are read", maxHostImages, e.at)
		}
		if err != nil {
			if i < len(host) {
				return nil, fmt.Errorf("container images: %s: %w", e.at, err)
			}
			s.logger.Warn("the images of a user's container engine could not be listed", "engine", e.name, "user", e.user, "error", err)
			continue
		}
		out = append(out, found...)
	}
	for _, w := range out {
		if c, ok := cache[w.key()]; ok && (c.Container == "" || slices.ContainsFunc(w.containers, func(l engineContainer) bool { return l.ID == c.Container })) {
			w.done = &c
		}
	}
	return out, remark
}

// list is the images one engine's running containers use; more says there
// were too many.
func (s *imageScanner) list(ctx context.Context, e containerEngine) (out []*imageWork, more bool, err error) {
	limit, most, wait := maxContainersListed, maxHostImages, 30*time.Second
	if e.user != "" {
		limit, most, wait = userEngineListed, maxUserImages, userEngineTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	client := newEngineClient(e)
	defer client.http.CloseIdleConnections()
	listed, err := client.list(ctx, limit)
	if err != nil {
		return nil, false, err
	}
	byID := map[string]*imageWork{}
	for _, l := range listed {
		id := strings.TrimPrefix(l.ImageID, "sha256:")
		if l.State != "running" || !imageIDRe.MatchString(id) || !containerIDRe.MatchString(l.ID) {
			continue
		}
		w := byID[id]
		if w == nil {
			if len(out) == most {
				more = true
				continue
			}
			w = &imageWork{engine: e, id: id, ref: l.ImageID}
			byID[id] = w
			out = append(out, w)
		}
		w.containers = append(w.containers, l)
		if name := boundField(configuredImage(ctx, client, l)); len(w.names) < 20 && !slices.Contains(w.names, name) {
			w.names = append(w.names, name)
		}
	}
	return out, more, nil
}

var containerIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// unreadImages reports whether some image of the host's is still to be read.
func unreadImages(work []*imageWork) bool {
	return slices.ContainsFunc(work, func(w *imageWork) bool { return w.engine.user == "" && w.done == nil })
}

// run reads what has not been read, until the deadline, and returns every
// image in use.
func (s *imageScanner) run(ctx context.Context, work []*imageWork, deadline time.Time, retry bool) []proto.SBOMImage {
	// New images before ones that already failed, the host's before users'.
	todo := slices.Clone(work)
	rank := func(w *imageWork) int {
		r := 0
		if w.done != nil {
			r = 1
		}
		if w.engine.user != "" {
			r += 2
		}
		return r
	}
	slices.SortStableFunc(todo, func(a, b *imageWork) int { return rank(a) - rank(b) })
	var userDeadline time.Time
	read := false
	for _, w := range todo {
		if w.done != nil && !w.done.Retry && !(retry && w.done.Image.Incomplete != "") {
			continue
		}
		lim, until := hostImageLimits, deadline
		if w.engine.user != "" {
			if userDeadline.IsZero() {
				userDeadline = time.Now().Add(userImageBudget)
			}
			lim = userImageLimits
			if userDeadline.Before(until) {
				until = userDeadline
			}
		}
		if ctx.Err() != nil {
			break
		}
		if !time.Now().Before(until) {
			continue
		}
		if t := time.Now().Add(lim.Time); t.Before(until) {
			until = t
		}
		done := s.read(ctx, w, lim, until)
		if ctx.Err() != nil {
			break
		}
		// A result from before is worth more than another failure to start.
		if w.done == nil || !done.Retry || w.done.Retry {
			w.done, read = &done, true
		}
		s.logger.Info("container image read", "image", strings.Join(w.names, " "), "packages", len(done.Image.Packages),
			"components", len(done.Image.Components), "incomplete", done.Image.Incomplete)
	}
	if read {
		s.saveCache(work)
	}
	return s.report(work)
}

// report is every image in use as the server gets it, within the room
// images have in the report.
func (s *imageScanner) report(work []*imageWork) []proto.SBOMImage {
	out := make([]proto.SBOMImage, 0, len(work))
	left, users := maxImageReport, maxUserImageReport
	for _, w := range work {
		im := proto.SBOMImage{Incomplete: "It has not been read yet: the scan ran out of time. The next one goes on from here."}
		if w.done != nil {
			im = w.done.Image
		}
		im.ID, im.Engine, im.EngineUser, im.Names = "sha256:"+w.id, w.engine.name, boundField(w.engine.user), w.names
		im.Containers = nil
		for _, l := range w.containers[:min(len(w.containers), 100)] {
			im.Containers = append(im.Containers, boundField(containerName(l)))
		}
		room := left
		if w.engine.user != "" {
			room = min(left, users)
		}
		size := fitImage(&im, room)
		if size > room {
			s.logger.Warn("a container image was left out of the report, which has no room for it", "image", strings.Join(w.names, " "))
			continue
		}
		left -= size
		if w.engine.user != "" {
			users -= size
		}
		out = append(out, im)
	}
	return out
}

// fitImage cuts an image's lists to what fits in room, saying so, and returns
// its size.
func fitImage(im *proto.SBOMImage, room int) int {
	for {
		raw, err := json.Marshal(im)
		if err != nil {
			return room + 1
		}
		n := len(im.Packages) + len(im.Components)
		if len(raw) <= room || n == 0 {
			return len(raw)
		}
		keep := min(int(float64(n)*float64(room)/float64(len(raw))*0.9), n-1)
		im.Packages = im.Packages[:min(keep, len(im.Packages))]
		im.Components = im.Components[:max(0, keep-len(im.Packages))]
		if im.Incomplete == "" {
			im.Incomplete = "Its list was cut short: this endpoint's images hold more software than one report carries."
		}
	}
}

// --- reading one image ------------------------------------------------------

func (s *imageScanner) read(ctx context.Context, w *imageWork, lim imageLimits, until time.Time) cachedImage {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	im := proto.SBOMImage{ReadAt: time.Now().UTC()}
	fail := func(why string, retry bool) cachedImage {
		im.Incomplete = why
		return cachedImage{Image: im, Retry: retry}
	}
	client := newEngineClient(w.engine)
	defer client.http.CloseIdleConnections()
	var about struct {
		Os           string `json:"Os"`
		Architecture string `json:"Architecture"`
		Size         int64  `json:"Size"`
	}
	if err := client.get(ctx, "/images/"+url.PathEscape(w.ref)+"/json", &about); err != nil {
		return fail("The container engine did not describe it.", true)
	}
	im.Architecture = about.Architecture
	if about.Os == "windows" {
		return fail("Windows images are not read.", false)
	}
	if about.Size > lim.Bytes {
		return fail(fmt.Sprintf("It is larger than the %d GB that are read of one image.", lim.Bytes>>30), false)
	}
	container, changed := unchangedContainer(ctx, client, w.containers)
	resp, err := client.request(ctx, "/containers/"+url.PathEscape(container)+"/export")
	if err != nil {
		return fail("The container engine did not hand over its files.", true)
	}
	defer resp.Body.Close()
	r := newImageReader(ctx, lim, s.dir)
	defer r.close()
	err = r.readArchive(resp.Body)
	r.fill(&im)
	out := cachedImage{Image: im}
	if changed {
		out.Container = container
		out.Image.Changed = true
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		out.Image.Incomplete, out.Retry = "It took longer to read than an image may.", true
	default:
		var problem imageProblem
		out.Image.Incomplete, out.Retry = err.Error(), errors.As(err, &problem) && problem.retry
	}
	return out
}

// unchangedContainer picks a container whose software is still its image's:
// the archive is of a container, with whatever was installed in it since. When
// each has changed, or the engine cannot say, the first one stands in.
func unchangedContainer(ctx context.Context, client *engineClient, containers []engineContainer) (id string, changed bool) {
	for _, l := range containers[:min(len(containers), 3)] {
		if ok, err := client.softwareChanged(ctx, l.ID); err == nil && !ok {
			return l.ID, false
		}
	}
	return containers[0].ID, true
}

// softwareChanged reports whether a container's own files touch anything that
// is read from an image.
func (c *engineClient) softwareChanged(ctx context.Context, id string) (bool, error) {
	body, done, err := c.open(ctx, "/containers/"+url.PathEscape(id)+"/changes")
	if err != nil {
		return false, err
	}
	defer done()
	dec := json.NewDecoder(body)
	tok, err := dec.Token()
	if err != nil || tok == nil { // null: no changes
		return false, err
	}
	if tok != json.Delim('[') {
		return false, errors.New("container engine answer not readable")
	}
	const deleted = 2
	for dec.More() {
		var change struct {
			Path string `json:"Path"`
			Kind int    `json:"Kind"`
		}
		if err := dec.Decode(&change); err != nil {
			return false, err
		}
		if imageManifest(change.Path) || change.Kind == deleted && !imageStateDir(change.Path) {
			return true, nil
		}
	}
	_, err = dec.Token()
	return false, err
}

// imageStateDir is where containers routinely delete files as they run.
func imageStateDir(p string) bool {
	return slices.ContainsFunc([]string{"/tmp/", "/run/", "/var/", "/etc/", "/root/", "/home/", "/dev/", "/proc/", "/sys/"},
		func(dir string) bool { return strings.HasPrefix(p, dir) })
}

// Where the package databases are. rpm's moved to /usr/lib/sysimage, and apk's
// to /usr/lib, with the old places linking there.
var (
	imageDpkgDir = "/var/lib/dpkg/"
	imageApkDBs  = []string{"/lib/apk/db/installed", "/usr/lib/apk/db/installed"}
	imageRpmDirs = []string{"/var/lib/rpm/", "/usr/lib/sysimage/rpm/"}
	imageRpmDBs  = []string{"rpmdb.sqlite", "Packages.db", "Packages"}
)

// imageManifest reports a file that says what is installed.
func imageManifest(p string) bool {
	dir, name := path.Split(p)
	switch {
	case p == imageDpkgDir+"status", dir == imageDpkgDir+"status.d/", slices.Contains(imageApkDBs, p),
		slices.Contains(imageRpmDirs, dir) && (slices.Contains(imageRpmDBs, name) || name == "rpmdb.sqlite-wal"):
		return true
	}
	lower := strings.ToLower(name)
	for _, suffix := range []string{".jar", ".war", ".ear", ".deps.json", ".gemspec", ".egg-info", ".dist-info"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return name == "package.json" && npmPackageDir(p) || imageLock(name) ||
		name == "METADATA" && strings.HasSuffix(dir, ".dist-info/") || name == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info/") ||
		name == "installed.json" && strings.HasSuffix(dir, "/composer/") || strings.HasSuffix(dir, "/conda-meta/") && strings.HasSuffix(name, ".json")
}

func imageLock(name string) bool {
	return name == "package-lock.json" || name == "yarn.lock" || name == "pnpm-lock.yaml"
}

// imageProblem is why an image was not read completely, as a sentence for the
// console. Retry says it may go better another time.
type imageProblem struct {
	text  string
	retry bool
}

func (e imageProblem) Error() string { return e.text }

func imageLimit(format string, args ...any) error {
	return imageProblem{text: fmt.Sprintf(format, args...)}
}

var errEngineStopped = imageProblem{"The container engine stopped in the middle of its files.", true}

// imageReader takes in one image's archive, entry by entry.
type imageReader struct {
	ctx  context.Context
	lim  imageLimits
	tmp  string
	scan *sbomScanner
	seed maphash.Seed

	// The entry being read.
	path  string
	entry *bufio.Reader
	size  int64

	packages  []proto.SBOMImagePackage
	osRelease [2]map[string]string // /etc/os-release, /usr/lib/os-release
	database  bool                 // a package database was found
	// owned are the files the distribution's packages own, by hash, and
	// files which file each of scan.comps came from. What a package owns is
	// that package, and its distribution's advisories are the ones to go by.
	owned   map[uint64]struct{}
	files   []uint64
	modules map[string]bool   // directories that have a node_modules
	locks   map[string][]byte // kept until it is known whether one does
	pending int64
	spilled *os.File
	noSpace bool  // a file could not be set aside
	problem error // the first limit or damage that left something out
}

func newImageReader(ctx context.Context, lim imageLimits, tmp string) *imageReader {
	r := &imageReader{ctx: ctx, lim: lim, tmp: tmp, seed: maphash.MakeSeed(), owned: map[uint64]struct{}{},
		modules: map[string]bool{}, locks: map[string][]byte{}}
	r.scan = newSBOMScanner(ctx, lim.Files, nil, nil)
	r.scan.image, r.scan.open, r.scan.hasDir = r, r.open, func(p string) bool { return r.modules[filepath.ToSlash(p)] }
	// A path in an image must never be looked up on the host.
	r.scan.hasFile = func(string) bool { return false }
	return r
}

func (r *imageReader) close() {
	if r.spilled != nil {
		r.spilled.Close()
		os.Remove(r.spilled.Name())
	}
}

func (r *imageReader) note(err error) {
	if r.problem == nil {
		r.problem = err
	}
}

// readArchive reads a tar stream to its end. The error says why what was read
// is not everything there is.
func (r *imageReader) readArchive(body io.Reader) error {
	in := &imageStream{ctx: r.ctx, r: body, left: r.lim.Bytes}
	tr := tar.NewReader(in)
	r.entry = bufio.NewReader(nil)
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			// A stream cut off between two files ends the same way for the
			// tar reader, but without the blocks of zeros that close it.
			if in.zeros < 512 {
				return errEngineStopped
			}
			break
		}
		if err != nil {
			return in.explain(err)
		}
		if entries++; entries > r.lim.Entries {
			return imageLimit("It has more than %d files.", r.lim.Entries)
		}
		if len(hdr.Name) > 4096 {
			continue
		}
		p := path.Clean("/" + strings.ToValidUTF8(hdr.Name, "_"))
		if i := strings.Index(p+"/", "/node_modules/"); i >= 0 && len(r.modules) < r.lim.Entries/10 {
			r.modules[p[:i]+"/node_modules"] = true
		}
		if hdr.Typeflag == tar.TypeLink {
			// The other name was read, unless it said nothing about what the
			// file is: a package manager's store, say.
			if imageManifest(p) && path.Base(p) != path.Base(path.Clean("/"+hdr.Linkname)) {
				r.note(imageLimit("Some of its package files are links to ones that could not be told apart."))
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size == 0 || r.skipped(p) {
			continue
		}
		r.path, r.size = p, hdr.Size
		r.entry.Reset(tr)
		if err := r.file(hdr.FileInfo()); err != nil {
			if in.err != nil {
				return in.explain(err)
			}
			return err
		}
	}
	for p, data := range r.locks {
		r.path, r.size = p, int64(len(data))
		r.entry.Reset(bytes.NewReader(data))
		if err := r.scanFile(p, nil); err != nil {
			return err
		}
	}
	if r.problem == nil && r.scan.errCount > 0 {
		r.problem = imageProblem{fmt.Sprintf("Some of its files could not be read (%d), the first: %s.", r.scan.errCount, r.scan.errs[0]), r.noSpace}
	}
	if r.problem == nil && r.distribution()["ID"] != "" && !r.database {
		r.problem = imageLimit("Its distribution's packages are not listed: no package database that mustra reads was found.")
	}
	return r.problem
}

func (r *imageReader) skipped(p string) bool {
	for _, dir := range []string{"/proc/", "/sys/", "/dev/", "/run/"} {
		if strings.HasPrefix(p, dir) {
			return true
		}
	}
	return strings.Contains(p, "/.git/") || strings.Contains(p, "/__pycache__/")
}

// file takes in the entry the archive is at. An error ends the reading.
func (r *imageReader) file(fi fs.FileInfo) error {
	p := r.path
	dir, name := path.Split(p)
	switch {
	case p == "/etc/os-release" || p == "/usr/lib/os-release":
		if data := r.content(64 << 10); data != nil {
			r.osRelease[btoi(p != "/etc/os-release")] = osReleaseFields(data)
		}
	case p == imageDpkgDir+"status", dir == imageDpkgDir+"status.d/" && !strings.HasSuffix(name, ".md5sums"):
		r.addPackages(func(data []byte, room int) ([]pkgdb.Package, error) { return pkgdb.Dpkg(data, room) })
	case dir == imageDpkgDir+"info/" && strings.HasSuffix(name, ".list"), dir == imageDpkgDir+"status.d/":
		if data := r.content(r.lim.Files.MaxManifest); data != nil {
			pkgdb.DpkgFiles(data, strings.HasSuffix(name, ".md5sums"), r.own)
		}
	case slices.Contains(imageApkDBs, p):
		r.addPackages(func(data []byte, room int) ([]pkgdb.Package, error) { return pkgdb.Apk(data, room, r.own) })
	case slices.Contains(imageRpmDirs, dir) && slices.Contains(imageRpmDBs, name):
		r.addPackages(func(data []byte, room int) ([]pkgdb.Package, error) { return pkgdb.Rpm(data, room, r.own) })
	case slices.Contains(imageRpmDirs, dir) && name == "rpmdb.sqlite-wal":
		r.note(imageLimit("Its rpm database was left with changes that are not in its main file."))
	case imageLock(name):
		if r.pending += r.size; r.pending > r.lim.MaxPending {
			r.note(imageLimit("It has more package lock files than are read."))
		} else if data := r.content(r.lim.Files.MaxManifest); data != nil {
			r.locks[p] = data
		}
	default:
		return r.scanFile(p, fs.FileInfoToDirEntry(fi))
	}
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// scanFile hands an entry to the parsers the host's own scan uses.
func (r *imageReader) scanFile(p string, d fs.DirEntry) error {
	dir, name := path.Dir(p), path.Base(p)
	var err error
	switch {
	case name == "METADATA" && strings.HasSuffix(dir, ".dist-info"), name == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info"):
		err = r.scan.pythonMetadata(p, dir)
	case d == nil:
		d = lockEntry{}
		fallthrough
	default:
		err = r.scan.file(p, name, d)
	}
	if r.scan.stopOr(err, nil) != nil {
		return imageLimit("It has %s.", r.scan.truncated)
	}
	return nil
}

// lockEntry stands in for a lock file's own entry, which has gone by.
type lockEntry struct{ fs.DirEntry }

func (lockEntry) Type() fs.FileMode          { return 0 }
func (lockEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

// content is the entry's whole content, or nil, noted, when it is too large or
// cannot be read.
func (r *imageReader) content(max int64) []byte {
	if r.size > max {
		r.note(imageLimit("%s is larger than is read.", r.path))
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(r.entry, r.size))
	if err != nil {
		r.note(imageLimit("%s could not be read.", r.path))
		return nil
	}
	return data
}

func (r *imageReader) addPackages(parse func([]byte, int) ([]pkgdb.Package, error)) {
	r.database = true
	data := r.content(r.lim.MaxDB)
	if data == nil {
		return
	}
	got, err := parse(data, r.lim.Packages-len(r.packages))
	for _, p := range got {
		out := proto.SBOMImagePackage{Name: p.Name, Version: p.Version, Module: p.Module}
		if p.Vendor != "" && !pkgdb.DistributionVendor(p.Vendor) {
			out.Vendor = p.Vendor
		}
		if p.Source != p.Name || p.SourceVersion != p.Version {
			out.Source, out.SourceVersion = p.Source, p.SourceVersion
		}
		r.packages = append(r.packages, out)
	}
	if err != nil {
		r.note(imageLimit("Not all of its packages are listed: %v.", err))
	}
}

func (r *imageReader) own(p string) {
	if len(r.owned) < maxOwnedFiles {
		r.owned[r.hash(p)] = struct{}{}
	}
}

// hash identifies a file whichever way its path is written: on a merged /usr,
// /lib and /usr/lib are one directory, and dpkg's lists use either.
func (r *imageReader) hash(p string) uint64 {
	if rest, ok := strings.CutPrefix(p, "/usr"); ok {
		for _, dir := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
			if strings.HasPrefix(rest, dir) {
				p = rest
			}
		}
	}
	return maphash.String(r.seed, p)
}

// found completes a component the scanner is about to add.
func (r *imageReader) found(c *proto.SBOMComponent) {
	// Only what the console shows of an image: the report has to hold many.
	*c = proto.SBOMComponent{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, Path: filepath.ToSlash(c.Path)}
	r.files = append(r.files, r.hash(r.path))
}

// osReleaseFields reads os-release's KEY=value lines.
func osReleaseFields(data []byte) map[string]string {
	out := map[string]string{}
	for line := range bytes.Lines(data) {
		if k, v, ok := strings.Cut(strings.TrimSpace(string(line)), "="); ok && !strings.HasPrefix(k, "#") {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}

func (r *imageReader) distribution() map[string]string {
	if r.osRelease[0] != nil {
		return r.osRelease[0]
	}
	return r.osRelease[1]
}

// fill writes down what was found.
func (r *imageReader) fill(im *proto.SBOMImage) {
	dist := r.distribution()
	im.OSID, im.OSVersion, im.OSName = boundField(strings.ToLower(dist["ID"])), boundField(dist["VERSION_ID"]), boundField(dist["PRETTY_NAME"])
	im.Packages = r.packages
	for i, c := range r.scan.comps {
		if _, owned := r.owned[r.files[i]]; !owned {
			im.Components = append(im.Components, c)
		}
	}
}

// peek is the first bytes of the entry.
func (r *imageReader) peek() []byte {
	b, _ := r.entry.Peek(4)
	return b
}

type memoryFile struct{ *bytes.Reader }

func (memoryFile) Close() error { return nil }

type spilledFile struct {
	io.ReaderAt
	size int64
}

func (f spilledFile) Size() int64 { return f.size }
func (spilledFile) Close() error  { return nil }

// open gives a parser the entry the archive is at; there is no other file to
// be had, whatever path is asked for.
func (r *imageReader) open(p string, max int64) (sbomFile, error) {
	if filepath.ToSlash(p) != r.path {
		return nil, fs.ErrNotExist
	}
	if r.size > max {
		return nil, errTooLarge{r.path, max}
	}
	if r.size <= r.lim.MaxMemory {
		data, err := io.ReadAll(io.LimitReader(r.entry, r.size))
		if err != nil {
			return nil, fmt.Errorf("%s could not be read", r.path)
		}
		return memoryFile{bytes.NewReader(data)}, nil
	}
	// Executables and jars are read from their end or middle, so a large one
	// has to be put down somewhere: in one file, used for one at a time.
	if r.spilled == nil {
		const pattern = ".sbom-image-*.tmp"
		if left, _ := filepath.Glob(filepath.Join(r.tmp, pattern)); left != nil { // by an agent that was stopped
			for _, f := range left {
				os.Remove(f)
			}
		}
		f, err := os.CreateTemp(r.tmp, pattern)
		if err != nil {
			r.noSpace = true
			return nil, fmt.Errorf("%s: no room to set it aside", r.path)
		}
		r.spilled = f
		if runtime.GOOS != "windows" {
			os.Remove(f.Name()) // gone with the process, whatever happens
		}
	}
	err := r.spilled.Truncate(0)
	var n int64
	if err == nil {
		n, err = io.Copy(io.NewOffsetWriter(r.spilled, 0), io.LimitReader(r.entry, r.size))
	}
	if err != nil {
		r.noSpace = true
		return nil, fmt.Errorf("%s: no room to set it aside", r.path)
	}
	return spilledFile{r.spilled, n}, nil
}

// imageStream is the archive as it comes in: bounded, and no faster than
// background work should be.
type imageStream struct {
	ctx   context.Context
	r     io.Reader
	left  int64
	since int64
	zeros int64 // how many zero bytes the stream ended with so far
	err   error
}

const imageBreathEvery = 8 << 20

var errImageTooLong = errors.New("over the limit")

func (s *imageStream) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if s.err = s.ctx.Err(); s.err != nil {
		return 0, s.err
	}
	if s.left <= 0 {
		s.err = errImageTooLong
		return 0, s.err
	}
	n, err := s.r.Read(p[:min(int64(len(p)), s.left)])
	s.left -= int64(n)
	if rest := bytes.TrimRight(p[:n], "\x00"); len(rest) == 0 {
		s.zeros += int64(n)
	} else {
		s.zeros = int64(n - len(rest))
	}
	if s.since += int64(n); s.since >= imageBreathEvery {
		s.since = 0
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// explain is why the stream ended early, in words for the console.
func (s *imageStream) explain(err error) error {
	switch {
	case s.err == errImageTooLong:
		return imageLimit("It has more data than is read of one image.")
	case s.err != nil || errors.Is(err, io.ErrUnexpectedEOF):
		return errEngineStopped
	}
	return imageProblem{"The container engine's archive of it is damaged.", true}
}
