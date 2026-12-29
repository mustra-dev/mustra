package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

type tarEntry struct {
	name, body, link string
	kind             byte
	mode             int64
}

func tarBytes(t testing.TB, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		if e.kind == 0 {
			e.kind = tar.TypeReg
		}
		if e.mode == 0 {
			e.mode = 0o644
		}
		if err := w.WriteHeader(&tar.Header{Name: e.name, Typeflag: e.kind, Linkname: e.link, Mode: e.mode, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const debianRelease = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"

// debianImage has the distribution's packages, a library one of them owns and
// software put in beside them.
func debianImage(t testing.TB) []byte {
	return tarBytes(t,
		tarEntry{name: "app/node_modules/lodash/package.json", body: `{"name":"lodash","version":"4.17.20"}`},
		tarEntry{name: "app/package-lock.json", body: `{"packages":{"node_modules/ghost":{"version":"9.9.9"}}}`},
		tarEntry{name: "etc/os-release", kind: tar.TypeSymlink, link: "../usr/lib/os-release"},
		tarEntry{name: "srv/package-lock.json", body: `{"packages":{"node_modules/minimist":{"version":"1.2.5"}}}`},
		tarEntry{name: "usr/lib/os-release", body: debianRelease},
		tarEntry{name: "usr/lib/python3/dist-packages/six-1.16.0.egg-info/PKG-INFO", body: "Name: six\nVersion: 1.16.0\n"},
		tarEntry{name: "usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA", body: "Name: requests\nVersion: 2.31.0\n"},
		tarEntry{name: "var/lib/dpkg/info/python3-six.list", body: "/.\n/lib/python3/dist-packages/six-1.16.0.egg-info/PKG-INFO\n"},
		tarEntry{name: "var/lib/dpkg/status", body: "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n\nPackage: python3-six\nStatus: install ok installed\nVersion: 1.16.0-4\n"},
	)
}

func readImage(t testing.TB, lim imageLimits, data []byte) (proto.SBOMImage, error) {
	t.Helper()
	r := newImageReader(context.Background(), lim, t.TempDir())
	defer r.close()
	err := r.readArchive(bytes.NewReader(data))
	var im proto.SBOMImage
	r.fill(&im)
	return im, err
}

func imageNames(im proto.SBOMImage) string {
	var out []string
	for _, p := range im.Packages {
		out = append(out, p.Name+"="+p.Version)
	}
	for _, c := range im.Components {
		out = append(out, c.Ecosystem+":"+c.Name+"="+c.Version)
	}
	return strings.Join(out, " ")
}

func TestImageContents(t *testing.T) {
	im, err := readImage(t, hostImageLimits, debianImage(t))
	if err != nil {
		t.Fatal(err)
	}
	// six belongs to python3-six, so it is not listed a second time; the lock
	// beside a node_modules is not an inventory.
	want := "libssl3=3.0.11-1~deb12u2 python3-six=1.16.0-4 npm:lodash=4.17.20 PyPI:requests=2.31.0 npm:minimist=1.2.5"
	if got := imageNames(im); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if im.OSID != "debian" || im.OSVersion != "12" || im.Packages[0].Source != "openssl" || im.Packages[1].Source != "" {
		t.Errorf("%+v", im)
	}
	if p := im.Components[0].Path; p != "/app/node_modules/lodash" {
		t.Errorf("path %q", p)
	}
}

func TestImageOfAnotherDistribution(t *testing.T) {
	im, err := readImage(t, hostImageLimits, tarBytes(t,
		tarEntry{name: "etc/os-release", body: "ID=alpine\nVERSION_ID=3.20.3\n"},
		tarEntry{name: "lib/apk/db/installed", body: "P:libcrypto3\nV:3.3.2-r0\no:openssl\nF:usr/lib\nR:libcrypto.so.3\n\n"}))
	if err != nil || imageNames(im) != "libcrypto3=3.3.2-r0" || im.OSID != "alpine" {
		t.Errorf("alpine: %v %+v", err, im)
	}
	// Distroless: one file per package.
	im, err = readImage(t, hostImageLimits, tarBytes(t,
		tarEntry{name: "usr/lib/os-release", body: debianRelease},
		tarEntry{name: "var/lib/dpkg/status.d/tzdata", body: "Package: tzdata\nVersion: 2026a-0\n"},
		tarEntry{name: "var/lib/dpkg/status.d/tzdata.md5sums", body: "0  usr/share/zoneinfo/UTC\n"}))
	if err != nil || imageNames(im) != "tzdata=2026a-0" {
		t.Errorf("distroless: %v %+v", err, im)
	}
	// Nothing recognised in an image without a distribution is no failure,
	// but a distribution without its package list is.
	if _, err = readImage(t, hostImageLimits, tarBytes(t, tarEntry{name: "hello", body: "x", mode: 0o755})); err != nil {
		t.Errorf("scratch: %v", err)
	}
	if _, err = readImage(t, hostImageLimits, tarBytes(t, tarEntry{name: "etc/os-release", body: debianRelease})); err == nil {
		t.Error("a distribution whose packages were not found reads as complete")
	}
}

// Names and links in an archive are only labels.
func TestImageStaysInside(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "node_modules", "secret", "package.json")
	writeFile(t, secret, `{"name":"host-secret","version":"1.0.0"}`)
	im, err := readImage(t, hostImageLimits, tarBytes(t,
		tarEntry{name: "../../../../etc/os-release", body: "ID=alpine\nVERSION_ID=3.20\n"},
		tarEntry{name: "lib/apk/db/installed", kind: tar.TypeSymlink, link: "/lib/apk/db/installed"},
		tarEntry{name: "lib/apk/db/installed", body: "P:musl\nV:1\n"},
		tarEntry{name: "app", kind: tar.TypeSymlink, link: outside},
		tarEntry{name: "app/node_modules/secret/package.json", kind: tar.TypeSymlink, link: secret},
		tarEntry{name: "app/node_modules/../../../../../x/node_modules/a/package.json", body: `{"name":"a","version":"1.0.0"}`},
	))
	if err != nil {
		t.Fatal(err)
	}
	if got := imageNames(im); got != "musl=1 npm:a=1.0.0" {
		t.Errorf("got %s", got)
	}
	if im.Components[0].Path != "/x/node_modules/a" {
		t.Errorf("path %q", im.Components[0].Path)
	}
	// A hard link to another file of the host's is not followed either, and
	// a manifest that is one is said to be missing.
	im, err = readImage(t, hostImageLimits, tarBytes(t, tarEntry{name: "app/node_modules/secret/package.json", kind: tar.TypeLink, link: secret + "x"}))
	if err == nil || len(im.Components) != 0 {
		t.Errorf("a hard link: %v %+v", err, im)
	}
}

func TestImageLimits(t *testing.T) {
	lim := hostImageLimits
	lim.Entries, lim.Bytes, lim.Packages, lim.MaxDB, lim.Files.MaxComponents = 50, 1<<20, 3, 4096, 3
	many := func(n int, f func(i int) tarEntry) []byte {
		var e []tarEntry
		for i := range n {
			e = append(e, f(i))
		}
		return tarBytes(t, e...)
	}
	bomb := zipBytes(t, map[string][]byte{"lib/a.jar": bytes.Repeat([]byte{0}, 40<<20)})
	for name, data := range map[string][]byte{
		"entries": many(60, func(i int) tarEntry { return tarEntry{name: fmt.Sprint("f", i)} }),
		"bytes":   many(3, func(i int) tarEntry { return tarEntry{name: fmt.Sprint("f", i), body: strings.Repeat("x", 500<<10)} }),
		"components": many(10, func(i int) tarEntry {
			return tarEntry{name: fmt.Sprintf("node_modules/p%d/package.json", i), body: fmt.Sprintf(`{"name":"p%d","version":"1"}`, i)}
		}),
		"packages": tarBytes(t, tarEntry{name: "var/lib/dpkg/status", body: strings.Repeat("Package: a\nVersion: 1\n\n", 10)}),
		"database": tarBytes(t, tarEntry{name: "var/lib/dpkg/status", body: strings.Repeat("Package: a\nVersion: 1\n\n", 1000)}),
		"nested":   tarBytes(t, tarEntry{name: "app.jar", body: string(bomb)}),
		"manifest": tarBytes(t, tarEntry{name: "node_modules/p/package.json", body: "[" + strings.Repeat(" ", 900<<10)}),
	} {
		lim := lim
		if name == "manifest" {
			lim.Files.MaxManifest = 1024
		}
		im, err := readImage(t, lim, data)
		var problem imageProblem
		if !errors.As(err, &problem) || problem.retry {
			t.Errorf("%s: %v", name, err)
		}
		if len(im.Packages) > 3 || len(im.Components) > 3 {
			t.Errorf("%s: over the limit: %d %d", name, len(im.Packages), len(im.Components))
		}
	}
	// A file that claims to be a terabyte, from an engine that keeps sending.
	var head bytes.Buffer
	if err := tar.NewWriter(&head).WriteHeader(&tar.Header{Name: "f", Mode: 0o644, Size: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	if err := newImageReader(context.Background(), lim, t.TempDir()).readArchive(io.MultiReader(&head, zeros{})); err == nil || !strings.Contains(err.Error(), "more data") {
		t.Errorf("endless: %v", err)
	}
	// Out of time.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := newImageReader(ctx, lim, t.TempDir()).readArchive(bytes.NewReader(debianImage(t))); err == nil {
		t.Error("a scan that was out of time reads as complete")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// Wherever the stream is cut, the image is not complete.
func TestImageCutOff(t *testing.T) {
	data := debianImage(t)
	end := len(data) - 1024 // the closing blocks
	for n := 0; n <= end; n += 256 {
		if _, err := readImage(t, hostImageLimits, data[:n]); err == nil {
			t.Fatalf("cut after %d of %d bytes, it reads as complete", n, len(data))
		}
	}
	if _, err := readImage(t, hostImageLimits, data); err != nil {
		t.Error(err)
	}
}

// A large executable goes through the temporary file, which does not stay.
func TestImageLargeBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	lim := hostImageLimits
	lim.MaxMemory = 1024
	dir := t.TempDir()
	r := newImageReader(context.Background(), lim, dir)
	if err := r.readArchive(bytes.NewReader(tarBytes(t, tarEntry{name: "usr/bin/tool", body: string(body), mode: 0o755}))); err != nil {
		t.Fatal(err)
	}
	var im proto.SBOMImage
	r.fill(&im)
	if findComp(im.Components, "Go", "stdlib") == nil {
		t.Errorf("no Go components: %s", imageNames(im))
	}
	if r.spilled == nil {
		t.Error("it was held in memory")
	}
	r.close()
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func FuzzImageArchive(f *testing.F) {
	f.Add(debianImage(f))
	f.Add(tarBytes(f, tarEntry{name: "app.jar", body: "PK\x05\x06" + strings.Repeat("\x00", 18)}, tarEntry{name: "bin/x", body: "\x7fELF" + strings.Repeat("\x02", 2000), mode: 0o755}))
	lim := userImageLimits
	lim.Files.MaxManifest, lim.MaxMemory = 64<<10, 64<<10
	f.Fuzz(func(t *testing.T, data []byte) {
		im, _ := readImage(t, lim, data)
		for _, c := range im.Components {
			if !strings.HasPrefix(c.Path, "/") || strings.Contains(c.Path, "/../") {
				t.Errorf("a path outside the image: %q", c.Path)
			}
		}
	})
}

// --- against an engine -------------------------------------------------------

type fakeImage struct {
	id, os    string
	size      int64
	container []string
	changes   map[string]string
	archive   []byte
}

// fakeImageEngine serves images and counts how often each was read.
func fakeImageEngine(t *testing.T, user string, images ...fakeImage) (containerEngine, map[string]int) {
	t.Helper()
	reads := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		if r.URL.Path == "/containers/json" {
			var out []map[string]any
			for _, im := range images {
				for _, c := range im.container {
					out = append(out, map[string]any{"Id": c, "Names": []string{"/" + c[:3]}, "Image": "app:" + im.id[:1], "ImageID": "sha256:" + im.id, "State": "running"})
				}
			}
			out = append(out, map[string]any{"Id": strings.Repeat("e", 64), "Image": "old", "ImageID": "sha256:" + strings.Repeat("e", 64), "State": "exited"})
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		for _, im := range images {
			if r.URL.Path == "/images/sha256:"+im.id+"/json" {
				_ = json.NewEncoder(w).Encode(map[string]any{"Os": im.os, "Architecture": "arm64", "Size": im.size})
				return
			}
			for _, c := range im.container {
				switch r.URL.Path {
				case "/containers/" + c + "/changes":
					io.WriteString(w, im.changes[c])
					return
				case "/containers/" + c + "/export":
					reads[c]++
					_, _ = w.Write(im.archive)
					return
				}
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return containerEngine{name: "docker", user: user, at: srv.URL, dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(srv.URL, "http://"))
	}}, reads
}

func hexID(c string) string { return strings.Repeat(c, 64) }

func scanImages(t *testing.T, s *imageScanner, retry bool) map[string]proto.SBOMImage {
	t.Helper()
	work, err := s.plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]proto.SBOMImage{}
	for _, im := range s.run(context.Background(), work, time.Now().Add(time.Minute), retry) {
		out[im.EngineUser+im.ID[7:8]] = im
	}
	return out
}

func TestImagesAreReadOnce(t *testing.T) {
	c1, c2, c3, c4, c5 := hexID("1"), hexID("2"), hexID("3"), hexID("4"), hexID("5")
	host, hostReads := fakeImageEngine(t, "",
		// The first container was upgraded in place, which is not the image.
		fakeImage{id: hexID("a"), container: []string{c1, c2}, archive: debianImage(t),
			changes: map[string]string{c1: `[{"Path":"/var/lib/dpkg/status","Kind":0}]`, c2: `[{"Path":"/var/log/x","Kind":2}]`}},
		fakeImage{id: hexID("b"), container: []string{c3}, os: "windows"},
		fakeImage{id: hexID("c"), container: []string{c4}, archive: debianImage(t)[:2048], changes: map[string]string{c4: "null"}},
		fakeImage{id: hexID("d"), container: []string{c5}, size: 1 << 50})
	// A user's engine that claims to have the host's image, with nothing in it.
	mine, _ := fakeImageEngine(t, "sam", fakeImage{id: hexID("a"), container: []string{hexID("6")}, archive: tarBytes(t), changes: map[string]string{hexID("6"): "null"}})
	s := &imageScanner{dir: t.TempDir(), logger: slog.New(slog.DiscardHandler),
		engines: func() (h, u []containerEngine) { return []containerEngine{host}, []containerEngine{mine} }}
	got := scanImages(t, s, false)
	if len(got) != 5 {
		t.Fatalf("%d images", len(got))
	}
	if a := got["a"]; len(a.Packages) != 2 || a.Incomplete != "" || a.Changed || a.Architecture != "arm64" || strings.Join(a.Containers, " ") != "111 222" || a.Names[0] != "app:a" {
		t.Errorf("a: %+v", a)
	}
	if got["b"].Incomplete == "" || got["c"].Incomplete == "" || got["d"].Incomplete == "" {
		t.Errorf("unread images read as complete: %+v", got)
	}
	if sam := got["sama"]; len(sam.Packages) != 0 || sam.EngineUser != "sam" {
		t.Errorf("sam's: %+v", sam)
	}
	if hostReads[c1] != 0 || hostReads[c2] != 1 || hostReads[c5] != 0 {
		t.Errorf("reads %v", hostReads)
	}
	// Again: only what went wrong is read again, by an agent that restarted.
	again := &imageScanner{dir: s.dir, logger: s.logger, engines: s.engines}
	if a := scanImages(t, again, false)["a"]; len(a.Packages) != 2 || a.Architecture != "arm64" {
		t.Errorf("remembered: %+v", a)
	}
	if hostReads[c2] != 1 || hostReads[c4] != 2 {
		t.Errorf("reads %v", hostReads)
	}
}

// When every container of an image has changed, that is said, and holds only
// for as long as the container that was read.
func TestImageReadFromAChangedContainer(t *testing.T) {
	im := fakeImage{id: hexID("a"), container: []string{hexID("1")}, archive: debianImage(t), changes: map[string]string{
		hexID("1"): `[{"Path":"/app/node_modules","Kind":2}]`, hexID("2"): `[{"Path":"/opt/x.jar","Kind":1}]`}}
	e, reads := fakeImageEngine(t, "", im)
	s := &imageScanner{dir: t.TempDir(), logger: slog.New(slog.DiscardHandler), engines: func() (h, u []containerEngine) { return []containerEngine{e}, nil }}
	if !scanImages(t, s, false)["a"].Changed || !scanImages(t, s, false)["a"].Changed || reads[hexID("1")] != 1 {
		t.Errorf("reads %v", reads)
	}
	im.container = []string{hexID("2")}
	e, reads = fakeImageEngine(t, "", im)
	if !scanImages(t, s, false)["a"].Changed || reads[hexID("2")] != 1 {
		t.Errorf("a new container: reads %v", reads)
	}
}

func TestImagesWithoutTheirEngine(t *testing.T) {
	down := containerEngine{name: "docker", at: "x", dial: func(context.Context) (net.Conn, error) { return nil, errors.New("down") }}
	root := t.TempDir()
	scan := func(host, users []containerEngine) proto.SBOMReport {
		return scanSBOM(context.Background(), sbomConfig{Roots: []string{root}, Images: &imageScanner{dir: root, logger: slog.New(slog.DiscardHandler),
			engines: func() (h, u []containerEngine) { return host, users }}}, defaultSBOMLimits)
	}
	// The host's engine does not answer: not the same as no images.
	if rep := scan([]containerEngine{down}, nil); rep.Images != nil || len(rep.Errors) != 1 {
		t.Errorf("%+v", rep)
	}
	down.user = "sam"
	rep := scan(nil, []containerEngine{down})
	if rep.Images == nil || len(rep.Images) != 0 {
		t.Errorf("a user's engine: %+v", rep)
	}
	raw, _ := json.Marshal(rep)
	if !strings.Contains(string(raw), `"images":[]`) {
		t.Errorf("no images is not told apart from not reading them: %s", raw)
	}
	if raw, _ = json.Marshal(proto.SBOMReport{}); strings.Contains(string(raw), "images") {
		t.Errorf("%s", raw)
	}
}

// One user's images cannot take the host's room in the report, and what does
// not fit is said to be missing.
func TestImageReportRoom(t *testing.T) {
	big := func(user string, n int) *imageWork {
		im := proto.SBOMImage{}
		for i := range n {
			im.Packages = append(im.Packages, proto.SBOMImagePackage{Name: fmt.Sprintf("package-%d", i), Version: strings.Repeat("1", 60)})
		}
		return &imageWork{engine: containerEngine{name: "docker", user: user}, id: hexID("a"), done: &cachedImage{Image: im}, containers: []engineContainer{{ID: hexID("1")}}}
	}
	s := &imageScanner{logger: slog.New(slog.DiscardHandler)}
	out := s.report([]*imageWork{big("", 100), big("sam", 9000), big("alex", 9000)})
	if len(out) < 2 || out[0].Incomplete != "" || len(out[0].Packages) != 100 {
		t.Fatalf("the host's image was cut: %+v", out[0].Incomplete)
	}
	users := 0
	for _, im := range out[1:] {
		raw, _ := json.Marshal(im)
		users += len(raw)
		if im.Incomplete == "" {
			t.Error("a list that was cut short reads as complete")
		}
	}
	if users > maxUserImageReport {
		t.Errorf("users' images take %d bytes", users)
	}
	out = s.report([]*imageWork{big("", 9000), big("", 9000), big("", 9000), big("", 9000)})
	if raw, _ := json.Marshal(out); len(raw) > maxImageReport+1024 {
		t.Errorf("images take %d bytes", len(raw))
	}
}
