package imageregistry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

const (
	digestOld = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestNew = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestParseImageRef(t *testing.T) {
	cases := []struct {
		in                   string
		domain, repo, tag, d string
	}{
		{"nginx", "docker.io", "library/nginx", "latest", ""},
		{"postgres:16.4-alpine", "docker.io", "library/postgres", "16.4-alpine", ""},
		{"linuxserver/plex:1.2", "docker.io", "linuxserver/plex", "1.2", ""},
		{"index.docker.io/library/redis", "docker.io", "library/redis", "latest", ""},
		{"ghcr.io/org/app:v1", "ghcr.io", "org/app", "v1", ""},
		{"registry.local:5000/team/app", "registry.local:5000", "team/app", "latest", ""},
		{"localhost/app:dev", "localhost", "app", "dev", ""},
		{"nginx@" + digestOld, "docker.io", "library/nginx", "latest", digestOld},
		{"nginx:1.27@" + digestOld, "docker.io", "library/nginx", "1.27", digestOld},
	}
	for _, c := range cases {
		got, err := ParseRef(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if got.Domain != c.domain || got.Repo != c.repo || got.Tag != c.tag || got.Digest != c.d {
			t.Errorf("%s: got %+v", c.in, got)
		}
	}
	// None of these may turn into a request.
	for _, bad := range []string{"", "sha256:" + strings.Repeat("a", 64), "ff3f1b244a4c", "<none>@<none>", "Upper/Case", "a/../b", "evil.example/a?x=1", "evil.example/a#b", "a b", "nginx@sha256:short"} {
		if got, err := ParseRef(bad); err == nil {
			t.Errorf("%q parsed: %+v", bad, got)
		}
	}
}

func TestNewerVersionTags(t *testing.T) {
	cases := []struct {
		current         string
		tags            []string
		newest, inMajor string
	}{
		{"16.4", []string{"16.3", "16.4", "16.5", "17.1", "17.2", "latest"}, "17.2", "16.5"},
		{"16.4", []string{"16.5"}, "16.5", ""},
		{"16.4", []string{"16.3", "15.9"}, "", ""},
		{"16.4-alpine", []string{"16.5", "16.5-alpine", "17-alpine", "16.5.1-alpine", "16.6-bookworm"}, "16.5-alpine", ""},
		{"v1.9.0", []string{"v1.10.0", "1.11.0", "v2.0.0-rc1", "v1.9.1"}, "v1.10.0", ""},
		{"16", []string{"17", "20240101", "16.5"}, "17", ""},
		{"9", []string{"10"}, "10", ""},
		{"1.2.3", []string{"1.2.10", "1.2.9"}, "1.2.10", ""},
		{"latest", []string{"1", "2"}, "", ""},
		{"1.2", []string{"99999999999999999999.1"}, "", ""},
	}
	for _, c := range cases {
		newest, inMajor := newerVersionTags(c.current, c.tags)
		if newest != c.newest || inMajor != c.inMajor {
			t.Errorf("%s in %v: got %q, %q; want %q, %q", c.current, c.tags, newest, inMajor, c.newest, c.inMajor)
		}
	}
}

// fakeRegistry behaves as Docker Hub does: everything needs an anonymous
// token from the realm, and a repository it is not told about is refused.
type fakeRegistry struct {
	*httptest.Server
	manifests  map[string]string // repo:tag -> digest
	tags       map[string][]string
	status     map[string]int // repo -> forced answer
	noHeader   bool
	gets       atomic.Int32
	heads      atomic.Int32
	tagLists   atomic.Int32
	sawAuthGet atomic.Bool
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{manifests: map[string]string{}, tags: map[string][]string{}, status: map[string]int{}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeRegistry) host() string { return strings.TrimPrefix(f.URL, "https://") }

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" {
		if r.Header.Get("Authorization") != "" {
			f.sawAuthGet.Store(true)
		}
		scope := r.URL.Query().Get("scope")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok " + scope})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v2/")
	repo, what := rest, ""
	for _, sep := range []string{"/manifests/", "/tags/list"} {
		if a, b, ok := strings.Cut(rest, sep); ok {
			repo, what = a, sep+b
		}
	}
	if r.Header.Get("Authorization") != "Bearer tok repository:"+repo+":pull" {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="fake",scope="repository:%s:pull"`, f.URL, repo))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if code := f.status[repo]; code != 0 {
		if code == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "600")
		}
		w.WriteHeader(code)
		return
	}
	if tag, ok := strings.CutPrefix(what, "/manifests/"); ok {
		digest, found := f.manifests[repo+":"+tag]
		if !found {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodHead {
			f.heads.Add(1)
		} else {
			f.gets.Add(1)
		}
		if !f.noHeader {
			w.Header().Set("Docker-Content-Digest", digest)
		}
		_, _ = w.Write([]byte("manifest"))
		return
	}
	f.tagLists.Add(1)
	all := f.tags[repo]
	last := r.URL.Query().Get("last")
	var page []string
	for _, tag := range all {
		if last == "" || tag > last {
			page = append(page, tag)
		}
		if len(page) == 2 {
			w.Header().Set("Link", fmt.Sprintf(`</v2/%s/tags/list?last=%s&n=2>; rel="next"`, repo, url.QueryEscape(tag)))
			break
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"name": repo, "tags": page})
}

func testChecker(f *fakeRegistry) *Checker {
	return New(slog.New(slog.DiscardHandler), Options{Client: f.Client()})
}

// rated checks one container's image and returns its row.
func rated(t *testing.T, c *Checker, image string, digests ...string) proto.ContainerInfo {
	t.Helper()
	if ref, err := ParseRef(image); err == nil && ref.Digest == "" {
		c.Refresh(context.Background(), []Ref{ref})
	}
	info := proto.ContainerInfo{Name: "c", Image: image}
	Rate(&info, digests, c)
	return info
}

func TestContainerUpdateConclusions(t *testing.T) {
	f := newFakeRegistry(t)
	h := f.host()
	f.manifests["app:latest"] = digestNew
	f.manifests["db:16.4"] = digestOld
	f.manifests["pin:1.0"] = digestOld
	f.manifests["same:2.0"] = digestOld
	f.manifests["moved:1.0"] = digestNew
	f.tags["db"] = []string{"16.3", "16.4", "16.5", "17.1"}
	f.tags["pin"] = []string{"1.0"}
	f.tags["same"] = []string{"2.0"}
	f.tags["moved"] = []string{"1.0", "1.1"}
	f.status["private"] = http.StatusForbidden
	f.status["busted"] = http.StatusInternalServerError

	repoDigest := func(repo, d string) string { return h + "/" + repo + "@" + d }
	cases := []struct {
		name, image string
		digests     []string
		update      string
		newer       string
		inMajor     string
		detail      string
	}{
		{"floating tag moved", h + "/app:latest", []string{repoDigest("app", digestOld)}, proto.ContainerUpdateAvailable, "", "", "different image"},
		{"floating tag current", h + "/app:latest", []string{repoDigest("app", digestNew)}, proto.ContainerUpToDate, "", "", ""},
		{"an older digest kept alongside the current one", h + "/app:latest", []string{repoDigest("app", digestOld), repoDigest("app", digestNew)}, proto.ContainerUpToDate, "", "", ""},
		{"pinned version with newer tags", h + "/db:16.4", []string{repoDigest("db", digestOld)}, proto.ContainerUpdateAvailable, "17.1", "16.5", "newer version tag"},
		{"pinned, nothing newer", h + "/pin:1.0", []string{repoDigest("pin", digestOld)}, proto.ContainerUpToDate, "", "", ""},
		{"pinned tag rebuilt and superseded", h + "/moved:1.0", []string{repoDigest("moved", digestOld)}, proto.ContainerUpdateAvailable, "1.1", "", "different image, and a newer"},
		{"built locally", h + "/app:latest", nil, proto.ContainerNotChecked, "", "", "no registry digest"},
		{"digest from another repository", h + "/app:latest", []string{"nginx@" + digestNew}, proto.ContainerNotChecked, "", "", "no registry digest"},
		{"pinned by digest", h + "/app@" + digestOld, []string{repoDigest("app", digestOld)}, proto.ContainerNotChecked, "", "", "Pinned by digest"},
		{"image ID", "sha256:" + strings.Repeat("c", 64), nil, proto.ContainerNotChecked, "", "", "no name"},
		{"forbidden", h + "/private:latest", []string{repoDigest("private", digestOld)}, proto.ContainerCheckFailed, "", "", "refused an anonymous check"},
		{"missing tag", h + "/app:gone", []string{repoDigest("app", digestOld)}, proto.ContainerCheckFailed, "", "", "does not have this tag"},
		{"registry error", h + "/busted:latest", []string{repoDigest("busted", digestOld)}, proto.ContainerCheckFailed, "", "", "status 500"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rated(t, testChecker(f), c.image, c.digests...)
			if got.Update != c.update || got.NewerTag != c.newer || got.NewerTagInMajor != c.inMajor {
				t.Errorf("got %+v", got)
			}
			if !strings.Contains(got.UpdateDetail, c.detail) {
				t.Errorf("detail %q does not say %q", got.UpdateDetail, c.detail)
			}
		})
	}
	if f.sawAuthGet.Load() {
		t.Error("a credential was sent to the token service")
	}
}

// A digest that matches is not "up to date" when the question that matters
// for a pinned version could not be asked.
func TestContainerTagListFailureIsNotUpToDate(t *testing.T) {
	f := newFakeRegistry(t)
	f.manifests["db:16.4"] = digestOld
	f.Server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tags/list") && r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.serve(w, r)
	})
	got := rated(t, testChecker(f), f.host()+"/db:16.4", f.host()+"/db@"+digestOld)
	if got.Update != proto.ContainerCheckFailed || !strings.Contains(got.UpdateDetail, "could not be listed") {
		t.Errorf("got %+v", got)
	}
}

func TestContainerManifestDigestFromBodyWithoutHeader(t *testing.T) {
	f := newFakeRegistry(t)
	f.noHeader = true
	f.manifests["app:latest"] = digestOld
	sum := sha256.Sum256([]byte("manifest")) // what the fake serves
	bodyDigest := "sha256:" + hex.EncodeToString(sum[:])
	got := rated(t, testChecker(f), f.host()+"/app:latest", f.host()+"/app@"+bodyDigest)
	if got.Update != proto.ContainerUpToDate || got.LatestDigest != bodyDigest || f.gets.Load() != 1 {
		t.Fatalf("got %+v after %d GETs", got, f.gets.Load())
	}
}

func TestImageCheckerCachesAndRetries(t *testing.T) {
	f := newFakeRegistry(t)
	f.manifests["app:latest"] = digestOld
	c := testChecker(f)
	at := time.Now()
	c.now = func() time.Time { return at }
	ref, _ := ParseRef(f.host() + "/app:latest")

	// Two containers of one image are one question.
	c.Refresh(context.Background(), []Ref{ref, ref})
	if got := f.heads.Load(); got != 1 {
		t.Fatalf("%d requests for one image", got)
	}
	c.Refresh(context.Background(), []Ref{ref})
	if got := f.heads.Load(); got != 1 {
		t.Fatalf("asked again inside the interval: %d", got)
	}
	at = at.Add(checkEvery + checkSpread)
	c.Refresh(context.Background(), []Ref{ref})
	if got := f.heads.Load(); got != 2 {
		t.Fatalf("did not ask after the interval: %d", got)
	}

	// An image no longer in use is forgotten.
	c.Refresh(context.Background(), nil)
	if _, ok := c.Result(ref); ok {
		t.Error("kept a result for an image nothing uses")
	}
}

func TestImageCheckerBacksOffOnRateLimit(t *testing.T) {
	f := newFakeRegistry(t)
	f.status["a"] = http.StatusTooManyRequests
	f.manifests["b:latest"] = digestOld
	c := testChecker(f)
	at := time.Now()
	c.now = func() time.Time { return at }
	a, _ := ParseRef(f.host() + "/a:latest")
	b, _ := ParseRef(f.host() + "/b:latest")

	c.Refresh(context.Background(), []Ref{a})
	if res, _ := c.Result(a); !strings.Contains(res.failure, "rate limit") {
		t.Fatalf("got %+v", res)
	}
	// The whole registry is left alone for as long as it asked.
	c.Refresh(context.Background(), []Ref{a, b})
	if _, ok := c.Result(b); ok {
		t.Fatal("asked a registry that said to back off")
	}
	at = at.Add(601 * time.Second)
	c.Refresh(context.Background(), []Ref{a, b})
	if res, ok := c.Result(b); !ok || res.digest != digestOld {
		t.Fatalf("did not resume: %+v", res)
	}
}

func TestImageCheckerUnreachableRegistryStopsTrying(t *testing.T) {
	f := newFakeRegistry(t)
	c := testChecker(f)
	ref, _ := ParseRef(f.host() + "/a:latest")
	ref2, _ := ParseRef(f.host() + "/b:latest")
	f.Close()
	c.Refresh(context.Background(), []Ref{ref})
	res, ok := c.Result(ref)
	if !ok || !strings.Contains(res.failure, "could not reach") {
		t.Fatalf("got %+v", res)
	}
	c.Refresh(context.Background(), []Ref{ref2})
	if _, ok := c.Result(ref2); ok {
		t.Error("kept trying a registry that is down")
	}
}

func TestParseBearerChallengeRefusesPlainHTTPRealm(t *testing.T) {
	if _, ok := parseBearerChallenge(`Basic realm="x"`); ok {
		t.Error("took a Basic challenge")
	}
	s := &registrySession{checker: New(slog.New(slog.DiscardHandler), Options{}), ref: Ref{Repo: "a"}}
	err := s.fetchToken(context.Background(), `Bearer realm="http://attacker.example/token"`)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("got %v", err)
	}
}

// loginRegistry wants a login, as a token (bearer) or on every request.
type loginRegistry struct {
	*httptest.Server
	bearer bool
	realm  string // the sign-in URL it names; its own when empty
	asked  atomic.Int32
}

func newLoginRegistry(t *testing.T, bearer bool) *loginRegistry {
	t.Helper()
	f := &loginRegistry{bearer: bearer}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.asked.Add(1)
		user, pass, basic := r.BasicAuth()
		good := basic && user == "robot" && pass == "s3cret-value"
		if r.URL.Path == "/token" {
			if !good {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "granted"})
			return
		}
		if (f.bearer && r.Header.Get("Authorization") != "Bearer granted") || (!f.bearer && !good) {
			challenge := `Basic realm="registry"`
			if f.bearer {
				realm := f.realm
				if realm == "" {
					realm = f.URL + "/token"
				}
				challenge = `Bearer realm="` + realm + `",service="x"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Docker-Content-Digest", digestNew)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *loginRegistry) host() string { return strings.TrimPrefix(f.URL, "https://") }

func (f *loginRegistry) checker(secret string) *Checker {
	return New(slog.New(slog.DiscardHandler), Options{Client: f.Client(), Asker: "The server",
		Login: &Login{Host: f.host(), Username: "robot", Secret: secret}})
}

func TestLoginReadsAPrivateImage(t *testing.T) {
	for _, bearer := range []bool{true, false} {
		f := newLoginRegistry(t, bearer)
		image, digest := f.host()+"/team/app:latest", f.host()+"/team/app@"+digestOld
		if got := rated(t, New(slog.New(slog.DiscardHandler), Options{Client: f.Client()}), image, digest); got.Update != proto.ContainerCheckFailed {
			t.Fatalf("bearer=%v: anonymous: %+v", bearer, got)
		}
		if got := rated(t, f.checker("s3cret-value"), image, digest); got.Update != proto.ContainerUpdateAvailable || got.LatestDigest != digestNew {
			t.Errorf("bearer=%v: with the login: %+v", bearer, got)
		}
	}
}

// One wrong password must not become one failed sign-in per image.
func TestRefusedLoginStopsAsking(t *testing.T) {
	for _, bearer := range []bool{true, false} {
		f := newLoginRegistry(t, bearer)
		c := f.checker("wrong-value")
		got := rated(t, c, f.host()+"/team/app:latest", f.host()+"/team/app@"+digestOld)
		if got.Update != proto.ContainerCheckFailed || got.UpdateDetail != refusedLogin {
			t.Fatalf("bearer=%v: %+v", bearer, got)
		}
		before := f.asked.Load()
		rated(t, c, f.host()+"/team/other:latest", f.host()+"/team/other@"+digestOld)
		if f.asked.Load() != before {
			t.Errorf("bearer=%v: tried the refused login again", bearer)
		}
	}
}

// collector is another host that a registry tries to have the login sent to.
func collector(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("another host was sent %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "granted"})
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

func TestLoginIsNotSentToAnotherHost(t *testing.T) {
	other, hits := collector(t)

	// The registry names another host's sign-in service.
	f := newLoginRegistry(t, true)
	f.realm = other.URL + "/token"
	got := rated(t, f.checker("s3cret-value"), f.host()+"/team/app:latest", f.host()+"/team/app@"+digestOld)
	if got.Update != proto.ContainerCheckFailed || !strings.Contains(got.UpdateDetail, "was not sent") || hits.Load() != 0 {
		t.Errorf("another realm: %+v after %d requests", got, hits.Load())
	}

	// It answers with a redirect: from the registry, and from its token service.
	for _, bearer := range []bool{true, false} {
		var r *loginRegistry
		r = &loginRegistry{Server: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch {
			case req.URL.Path == "/token" || req.Header.Get("Authorization") != "":
				http.Redirect(w, req, other.URL+req.URL.Path, http.StatusTemporaryRedirect)
			case bearer:
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+r.URL+`/token"`)
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))}
		defer r.Close()
		got := rated(t, r.checker("s3cret-value"), r.host()+"/team/app:latest", r.host()+"/team/app@"+digestOld)
		if got.Update != proto.ContainerCheckFailed || !strings.Contains(got.UpdateDetail, "redirected to another host") || hits.Load() != 0 {
			t.Errorf("bearer=%v redirect: %+v after %d requests", bearer, got, hits.Load())
		}
	}

	// An image elsewhere is not this login's business.
	c := f.checker("s3cret-value")
	ref, _ := ParseRef(strings.TrimPrefix(other.URL, "https://") + "/team/app:latest")
	c.Refresh(context.Background(), []Ref{ref})
	if _, ok := c.Result(ref); ok || hits.Load() != 0 {
		t.Error("asked another registry with this login")
	}
}

// The operator names the sign-in host: the login goes there and to the
// registry, and still to no third.
func TestLoginAtTheNamedSignInHost(t *testing.T) {
	signIn := newLoginRegistry(t, true)
	other, hits := collector(t)
	f := newLoginRegistry(t, true)
	named := func() *Checker {
		return New(slog.New(slog.DiscardHandler), Options{Client: f.Client(),
			Login: &Login{Host: f.host(), SignInHost: signIn.host(), Username: "robot", Secret: "s3cret-value"}})
	}
	image, digest := f.host()+"/team/app:latest", f.host()+"/team/app@"+digestOld

	f.realm = signIn.URL + "/token"
	if got := rated(t, f.checker("s3cret-value"), image, digest); !strings.Contains(got.UpdateDetail, signIn.host()) || signIn.asked.Load() != 0 {
		t.Errorf("not named: %+v after %d requests", got, signIn.asked.Load())
	}
	if got := rated(t, named(), image, digest); got.Update != proto.ContainerUpdateAvailable || signIn.asked.Load() != 1 {
		t.Errorf("named: %+v", got)
	}

	f.realm = other.URL + "/token"
	if got := rated(t, named(), image, digest); !strings.Contains(got.UpdateDetail, strings.TrimPrefix(other.URL, "https://")) || hits.Load() != 0 {
		t.Errorf("a third host: %+v after %d requests", got, hits.Load())
	}
	f.realm = "http://" + signIn.host() + "/token"
	if got := rated(t, named(), image, digest); !strings.Contains(got.UpdateDetail, "other than https") {
		t.Errorf("without https: %+v", got)
	}

	// The sign-in host passes it on.
	redirect := httptest.NewTLSServer(http.RedirectHandler(other.URL+"/token", http.StatusTemporaryRedirect))
	defer redirect.Close()
	f.realm = redirect.URL + "/token"
	c := New(slog.New(slog.DiscardHandler), Options{Client: f.Client(),
		Login: &Login{Host: f.host(), SignInHost: strings.TrimPrefix(redirect.URL, "https://"), Username: "robot", Secret: "s3cret-value"}})
	if got := rated(t, c, image, digest); !strings.Contains(got.UpdateDetail, "redirected to another host") || hits.Load() != 0 {
		t.Errorf("a redirect: %+v after %d requests", got, hits.Load())
	}
}

func TestSignInElsewhereNamesOnlyAHost(t *testing.T) {
	for realm, want := range map[string]string{"https://Auth.example.com/jwt": "auth.example.com,", "https://a%20b/x": "not usable", "https://[::1]/x": "not usable"} {
		u, err := url.Parse(realm)
		if err != nil {
			continue
		}
		if got := signInElsewhere(u); !strings.Contains(got, want) {
			t.Errorf("%s: %s", realm, got)
		}
	}
}

func TestMaySignIn(t *testing.T) {
	cases := []struct {
		login, realm string
		want         bool
	}{
		{"registry.gitlab.example+gitlab.example", "https://gitlab.example/jwt/auth", true},
		{"registry.gitlab.example+gitlab.example", "https://registry.gitlab.example/jwt/auth", true},
		{"registry.gitlab.example+gitlab.example", "https://gitlab.example:8443/jwt/auth", false},
		{"registry.gitlab.example+gitlab.example", "https://sub.gitlab.example/jwt/auth", false},
		{"registry.gitlab.example+gitlab.example", "https://gitlab.example.evil.example/jwt/auth", false},
		{"docker.io", "https://auth.docker.io/token", true},
		{"docker.io", "https://auth.docker.io.evil.example/token", false},
		{"ghcr.io", "https://ghcr.io/token", true},
		{"ghcr.io", "https://ghcr.io:443/token", true},
		{"ghcr.io", "https://ghcr.io:8443/token", false},
		{"ghcr.io", "https://auth.docker.io/token", false},
		{"ghcr.io", "https://sub.ghcr.io/token", false},
		{"registry.example.com:5000", "https://registry.example.com:5000/token", true},
		{"registry.example.com:5000", "https://registry.example.com/token", false},
	}
	for _, c := range cases {
		u, err := url.Parse(c.realm)
		if err != nil {
			t.Fatal(err)
		}
		host, signIn, _ := strings.Cut(c.login, "+")
		if got := New(slog.New(slog.DiscardHandler), Options{Login: &Login{Host: host, SignInHost: signIn}}).maySignIn(u); got != c.want {
			t.Errorf("%s to %s: %v", c.login, c.realm, got)
		}
	}
}

// Nothing a check can say or log contains the login.
func TestLoginStaysOutOfMessagesAndLogs(t *testing.T) {
	var log strings.Builder
	f := newLoginRegistry(t, false)
	c := New(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})), Options{Client: f.Client(),
		Login: &Login{Host: f.host(), Username: "robot", Secret: "wrong-value"}})
	ref, _ := ParseRef(f.host() + "/team/app:latest")
	c.Refresh(context.Background(), []Ref{ref})
	res, _ := c.Result(ref)
	f.Close()
	down, _ := ParseRef(f.host() + "/team/down:latest")
	c.blocked = map[string]time.Time{}
	c.Refresh(context.Background(), []Ref{ref, down})
	res2, _ := c.Result(down)
	for _, s := range []string{log.String(), res.Failure(), res2.Failure()} {
		if s == "" || strings.Contains(s, "wrong-value") || strings.Contains(s, "robot") {
			t.Errorf("empty or leaking: %q", s)
		}
	}
}
