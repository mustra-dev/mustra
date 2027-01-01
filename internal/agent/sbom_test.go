package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// zipBytes builds an archive from name -> content.
func zipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sbomFixture lays out one of everything the collector reads.
func sbomFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	app := filepath.Join(root, "srv", "webapp")
	writeFile(t, filepath.Join(app, "package.json"), `{"name":"webapp","version":"1.0.0"}`)
	writeFile(t, filepath.Join(app, "node_modules", "lodash", "package.json"), `{"name":"lodash","version":"4.17.20","license":"MIT"}`)
	writeFile(t, filepath.Join(app, "node_modules", "lodash", "fp", "package.json"), `{"name":"not-a-package","version":"0"}`)
	writeFile(t, filepath.Join(app, "node_modules", "@babel", "core", "package.json"), `{"name":"@babel/core","version":"7.22.0","license":{"type":"MIT"}}`)
	writeFile(t, filepath.Join(app, "node_modules", "@babel", "core", "node_modules", "semver", "package.json"), `{"name":"semver","version":"6.3.0"}`)
	// A project with only a lock file.
	writeFile(t, filepath.Join(root, "srv", "locked", "package-lock.json"),
		`{"lockfileVersion":3,"packages":{"":{"name":"locked"},"node_modules/minimist":{"version":"1.2.5"},"node_modules/a/node_modules/@x/y":{"version":"2.0.0"}}}`)
	// A lock beside node_modules is ignored: the packages are reported.
	writeFile(t, filepath.Join(app, "package-lock.json"), `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"},"node_modules/ghost":{"version":"9.9.9"}}}`)

	site := filepath.Join(root, "opt", "venv", "lib", "python3.12", "site-packages")
	writeFile(t, filepath.Join(site, "Requests-2.31.0.dist-info", "METADATA"), "Metadata-Version: 2.1\nName: Requests\nVersion: 2.31.0\nLicense: Apache 2.0\n\nbody text\nName: wrong\n")
	writeFile(t, filepath.Join(site, "PyYAML.egg-info", "PKG-INFO"), "Name: PyYAML\nVersion: 5.3.1\n")
	writeFile(t, filepath.Join(site, "six-1.16.0.egg-info"), "Name: six\nVersion: 1.16.0\n")

	inner := zipBytes(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\r\n"),
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": []byte("#Generated\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"),
	})
	deeper := zipBytes(t, map[string][]byte{"lib/jackson-databind-2.9.8.jar": zipBytes(t, map[string][]byte{"x.class": []byte("x")})})
	fat := zipBytes(t, map[string][]byte{
		"META-INF/maven/com.example/fatapp/pom.properties": []byte("groupId=com.example\nartifactId=fatapp\nversion=3.0.0\n"),
		"BOOT-INF/lib/log4j-core-2.14.1.jar":               inner,
		"BOOT-INF/lib/wrapper.jar":                         deeper,
	})
	writeFile(t, filepath.Join(root, "opt", "app", "fatapp.jar"), string(fat))
	writeFile(t, filepath.Join(root, "opt", "tomcat", "lib", "commons-text-1.9.jar"),
		string(zipBytes(t, map[string][]byte{"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\nImplementation-Title: Apache Commons Text\nImplementation-Version: 1.9\n")})))

	writeFile(t, filepath.Join(root, "opt", "dotnet", "MyApp.deps.json"),
		`{"libraries":{"MyApp/1.0.0":{"type":"project"},"Newtonsoft.Json/12.0.1":{"type":"package"}}}`)
	writeFile(t, filepath.Join(root, "var", "gems", "specifications", "rack-2.2.3.gemspec"),
		"Gem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"2.2.3\"\n  s.licenses = [\"MIT\".freeze]\nend\n")
	// A gem that comes with Ruby itself is listed in a directory of its own.
	writeFile(t, filepath.Join(root, "var", "gems", "specifications", "default", "json-2.7.2.gemspec"),
		"Gem::Specification.new do |s|\n  s.name = \"json\".freeze\n  s.version = \"2.7.2\".freeze\nend\n")

	// A Go binary: this test binary carries build info.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dstPath := filepath.Join(root, "opt", "bin", "gotool")
	if runtimeIsWindows() {
		dstPath += ".exe"
	}
	_ = os.MkdirAll(filepath.Dir(dstPath), 0o755)
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	dst.Close()

	// Excluded and skipped places.
	writeFile(t, filepath.Join(root, "excluded", "node_modules", "evil", "package.json"), `{"name":"evil","version":"1.0.0"}`)
	writeFile(t, filepath.Join(root, ".git", "node_modules", "hidden", "package.json"), `{"name":"hidden","version":"1.0.0"}`)
	return root
}

func runtimeIsWindows() bool { return filepath.Separator == '\\' }

func findComp(comps []proto.SBOMComponent, eco, name string) *proto.SBOMComponent {
	for i := range comps {
		if comps[i].Ecosystem == eco && comps[i].Name == name {
			return &comps[i]
		}
	}
	return nil
}

func TestSBOMScanFindsEveryEcosystem(t *testing.T) {
	root := sbomFixture(t)
	rep := scanSBOM(context.Background(), sbomConfig{Roots: []string{root}, Exclude: []string{filepath.Join(root, "excluded")}}, defaultSBOMLimits)
	if rep.Truncated {
		t.Fatalf("truncated: %s", rep.TruncatedReason)
	}
	want := []struct{ eco, name, version string }{
		{"npm", "lodash", "4.17.20"},
		{"npm", "@babel/core", "7.22.0"},
		{"npm", "semver", "6.3.0"},
		{"npm", "minimist", "1.2.5"},
		{"npm", "@x/y", "2.0.0"},
		{"PyPI", "requests", "2.31.0"},
		{"PyPI", "pyyaml", "5.3.1"},
		{"PyPI", "six", "1.16.0"},
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		{"Maven", "com.example:fatapp", "3.0.0"},
		{"Maven", "jackson-databind", "2.9.8"},
		{"Maven", "commons-text", "1.9"},
		{"NuGet", "Newtonsoft.Json", "12.0.1"},
		{"RubyGems", "rack", "2.2.3"},
		{"RubyGems", "json", "2.7.2"},
		{"Go", "stdlib", ""},
	}
	for _, w := range want {
		c := findComp(rep.Components, w.eco, w.name)
		if c == nil {
			t.Errorf("missing %s %s; got %+v", w.eco, w.name, rep.Components)
			continue
		}
		if w.version != "" && c.Version != w.version {
			t.Errorf("%s %s: version %q, want %q", w.eco, w.name, c.Version, w.version)
		}
		if c.Path == "" {
			t.Errorf("%s %s: no path", w.eco, w.name)
		}
	}
	for _, unwanted := range []string{"not-a-package", "ghost", "evil", "hidden", "webapp"} {
		if findComp(rep.Components, "npm", unwanted) != nil {
			t.Errorf("reported %q, which it should not have", unwanted)
		}
	}
	log4j := findComp(rep.Components, "Maven", "org.apache.logging.log4j:log4j-core")
	if log4j.PURL != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
		t.Errorf("log4j purl %q", log4j.PURL)
	}
	if !strings.HasSuffix(log4j.Path, "fatapp.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar") || !strings.HasSuffix(log4j.Owner, "fatapp.jar") {
		t.Errorf("log4j path %q owner %q", log4j.Path, log4j.Owner)
	}
	if jd := findComp(rep.Components, "Maven", "jackson-databind"); !strings.Contains(jd.Path, "wrapper.jar!/lib/jackson-databind-2.9.8.jar") {
		t.Errorf("doubly nested jar path %q", jd.Path)
	}
	if b := findComp(rep.Components, "npm", "@babel/core"); b.PURL != "pkg:npm/%40babel/core@7.22.0" || b.License != "MIT" ||
		b.Owner != filepath.Join(root, "srv", "webapp") {
		t.Errorf("@babel/core: %+v", b)
	}
	if r := findComp(rep.Components, "PyPI", "requests"); r.Owner != filepath.Join(root, "opt", "venv") || r.PURL != "pkg:pypi/requests@2.31.0" {
		t.Errorf("requests: %+v", r)
	}
	for _, name := range []string{"rack", "json"} {
		if c := findComp(rep.Components, "RubyGems", name); c == nil || c.Owner != filepath.Join(root, "var", "gems") {
			t.Errorf("%s: %+v", name, c)
		}
	}
	if findComp(rep.Components, "Go", "stdlib").Owner == "" {
		t.Error("Go stdlib without its binary as owner")
	}
	if rep.FilesExamined == 0 || len(rep.Roots) != 1 {
		t.Errorf("roots %v, examined %d", rep.Roots, rep.FilesExamined)
	}
}

func TestSBOMScanLimitsMarkTruncation(t *testing.T) {
	root := sbomFixture(t)
	lim := defaultSBOMLimits
	lim.MaxComponents = 3
	rep := scanSBOM(context.Background(), sbomConfig{Roots: []string{root}}, lim)
	if !rep.Truncated || len(rep.Components) != 3 || !strings.Contains(rep.TruncatedReason, "components") {
		t.Fatalf("component limit: truncated=%v reason=%q n=%d", rep.Truncated, rep.TruncatedReason, len(rep.Components))
	}
	lim = defaultSBOMLimits
	lim.MaxEntries = 5
	rep = scanSBOM(context.Background(), sbomConfig{Roots: []string{root}}, lim)
	if !rep.Truncated || !strings.Contains(rep.TruncatedReason, "files and directories") {
		t.Fatalf("entry limit: %+v", rep.TruncatedReason)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep = scanSBOM(ctx, sbomConfig{Roots: []string{root}}, defaultSBOMLimits)
	if !rep.Truncated || rep.TruncatedReason != "cancelled" {
		t.Fatalf("cancelled scan: %q", rep.TruncatedReason)
	}
	lim = defaultSBOMLimits
	lim.MaxDepth = 0
	rep = scanSBOM(context.Background(), sbomConfig{Roots: []string{root}}, lim)
	if findComp(rep.Components, "Maven", "org.apache.logging.log4j:log4j-core") != nil {
		t.Error("followed a nested archive past the depth limit")
	}
}

func TestFitSBOMReportTrimsToSize(t *testing.T) {
	rep := proto.SBOMReport{ScannedAt: time.Now()}
	for i := 0; i < 2000; i++ {
		rep.Components = append(rep.Components, proto.SBOMComponent{Ecosystem: "npm", Name: strings.Repeat("x", 40), Version: "1.0.0", Path: strings.Repeat("/p", 40)})
	}
	raw, out, err := fitSBOMReport(rep, 50_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 50_000 || !out.Truncated || len(out.Components) == 0 || len(out.Components) >= 2000 {
		t.Fatalf("size %d, truncated %v, kept %d", len(raw), out.Truncated, len(out.Components))
	}
}

func TestJavaIdentityFallbacks(t *testing.T) {
	cases := []struct {
		mf                        map[string]string
		file, group, art, version string
	}{
		{nil, "log4j-api-2.14.1.jar", "", "log4j-api", "2.14.1"},
		{map[string]string{"Bundle-SymbolicName": "org.foo.bar;singleton:=true", "Bundle-Version": "1.2.3"}, "x.jar", "", "org.foo.bar", "1.2.3"},
		{map[string]string{"Implementation-Title": "Some Prose Title", "Implementation-Version": "4.0"}, "thing-4.0.jar", "", "thing", "4.0"},
		{nil, "noversion.jar", "", "", ""},
	}
	for _, c := range cases {
		g, a, v := javaIdentity(c.mf, c.file)
		if g != c.group || a != c.art || v != c.version {
			t.Errorf("%s: got %q %q %q", c.file, g, a, v)
		}
	}
}

func TestParseSBOMPathList(t *testing.T) {
	got := ParseSBOMPathList(" /opt , /srv" + string(os.PathListSeparator) + "/home ")
	if len(got) != 3 || got[0] != "/opt" || got[2] != "/home" {
		t.Fatalf("%q", got)
	}
}
