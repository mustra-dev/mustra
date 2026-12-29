// Package imageregistry asks a container registry whether an image has an
// update. The agent asks anonymously about the images on its host; the
// server asks with a login an operator stored, for the registries it has one
// for, so that login never reaches an endpoint.
package imageregistry

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Whether a container image has an update, asked of the image's registry.
//
// The endpoint asks first because it can already reach the registries its
// images came from, and the server may not. It asks anonymously: a host's
// registry logins are not read, so a private image is reported as not
// checkable, never as current.
//
// A digest comparison answers "has this tag moved?", which is the whole
// question for latest. For postgres:16.4 the tag rarely moves and the real
// question is whether 16.5 exists, so version tags also list the repository.
// Manifests are read with HEAD, which Docker Hub does not count as a pull.

const (
	CheckBudget = 2 * time.Minute
	checkers    = 4
	// Images change on a scale of days. A long interval, spread out per
	// image, keeps a large host well inside registries' rate limits.
	checkEvery  = 6 * time.Hour
	checkSpread = time.Hour
	retryEvery  = time.Hour
	// How long a registry is left alone after it stopped answering or asked
	// for less traffic without saying how long.
	registryBackoff    = 15 * time.Minute
	registryMaxBackoff = 6 * time.Hour

	registryRequestTimeout = 20 * time.Second
	maxRegistryResponse    = 8 << 20
	maxTagPages            = 20
	tagPageSize            = 1000

	manifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
		"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)

// Plain enough to be safe in a URL; anything else is not checked at all.
var (
	imageDomainRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]+)?$`)
	imageRepoRe   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._-]+|/)[a-z0-9]+)*$`)
	imageTagRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	imageDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// An engine shows a container's image as its ID once the tag has moved
	// on. Parsed as a name it would be a Docker Hub image nobody has.
	ImageIDRe = regexp.MustCompile(`^(?:sha256:)?[0-9a-f]{12,64}$`)
)

// Ref is a parsed image reference: docker.io/library/postgres:16.4.
type Ref struct {
	Domain string
	Repo   string
	Tag    string
	Digest string
}

func (r Ref) key() string { return r.Domain + "/" + r.Repo + ":" + r.Tag }

// host is where the registry's API lives.
func (r Ref) host() string {
	if r.Domain == "docker.io" {
		return "registry-1.docker.io"
	}
	return r.Domain
}

// ParseRef follows Docker's normalisation: the first path component is
// a registry only if it could not be a Docker Hub namespace, and an image
// with no namespace is in library/.
func ParseRef(s string) (Ref, error) {
	var ref Ref
	if ImageIDRe.MatchString(s) {
		return ref, errors.New("an image ID, not a reference")
	}
	rest, digest, hasDigest := strings.Cut(s, "@")
	if hasDigest {
		if !imageDigestRe.MatchString(digest) {
			return ref, errors.New("unsupported digest")
		}
		ref.Digest = digest
	}
	if first, after, ok := strings.Cut(rest, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		ref.Domain, rest = strings.ToLower(first), after
	} else {
		ref.Domain = "docker.io"
	}
	if ref.Domain == "index.docker.io" {
		ref.Domain = "docker.io"
	}
	// A colon in the last path component is the tag; one earlier was a port.
	if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
		rest, ref.Tag = rest[:i], rest[i+1:]
	} else {
		ref.Tag = "latest"
	}
	if ref.Domain == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	ref.Repo = rest
	if !imageDomainRe.MatchString(ref.Domain) || !imageRepoRe.MatchString(ref.Repo) || !imageTagRe.MatchString(ref.Tag) {
		return ref, errors.New("not a valid image reference")
	}
	return ref, nil
}

// Result is what a registry said about one image and tag.
type Result struct {
	digest       string
	newerTag     string
	newerInMajor string
	failure      string // why the tag could not be read; the rest is then empty
	tagsFailure  string // why newer tags could not be listed
	checkedAt    time.Time
	due          time.Time
}

// Login is a registry login an operator stored. It is sent to Host and, when
// they named one, SignInHost, over https and nowhere else.
type Login struct {
	Host       string // as image references name it: ghcr.io, registry.example.com:5000, docker.io
	SignInHost string // where the registry signs in, when that is another host
	Username   string
	Secret     string
}

// Options change how a Checker asks. The zero value is the agent's: an
// anonymous check with the default client.
type Options struct {
	Client *http.Client
	Login  *Login
	// Asker names who could not reach a registry, at the start of a sentence.
	Asker string
	// Explain gives a sentence for a connection error it recognises.
	Explain func(error) string
}

type Checker struct {
	opts    Options
	client  *http.Client
	logger  *slog.Logger
	now     func() time.Time
	running sync.Mutex // one pass at a time; a second reads what the first found

	mu      sync.Mutex
	results map[string]Result
	blocked map[string]time.Time // registry host -> leave alone until
}

func New(logger *slog.Logger, opts Options) *Checker {
	if opts.Asker == "" {
		opts.Asker = "This endpoint"
	}
	client := &http.Client{}
	if opts.Client != nil {
		*client = *opts.Client
	}
	client.Timeout = registryRequestTimeout
	withLogin := opts.Login != nil
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return &registryError{detail: "The registry redirected too many times."}
		}
		if req.URL.Scheme != "https" {
			return &registryError{detail: "The registry redirected away from https, which was not followed."}
		}
		// net/http drops Authorization for another domain but keeps it for
		// a subdomain; neither host is the one the login was entered for.
		if withLogin && !sameHost(req.URL, via[0].URL) {
			return &registryError{detail: "The registry redirected to another host, which was not followed: the login is not for that one."}
		}
		return nil
	}
	return &Checker{
		opts:    opts,
		logger:  logger,
		now:     time.Now,
		results: map[string]Result{},
		blocked: map[string]time.Time{},
		client:  client,
	}
}

func sameHost(a, b *url.URL) bool { return hostPort(a) == hostPort(b) }

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) + ":" + port
}

// ValidHost reports whether a registry can be named this way.
func ValidHost(h string) bool { return len(h) <= 255 && imageDomainRe.MatchString(h) }

// maySignIn reports whether the login may be sent to a sign-in service: on the
// registry's own host, on the one the operator named, or Docker Hub's, which
// is known to be a different one. Any other is the registry's word alone, and
// a compromised registry could name its own collector.
func (c *Checker) maySignIn(realm *url.URL) bool {
	login := c.opts.Login
	return sameHost(realm, &url.URL{Host: Ref{Domain: login.Host}.host()}) ||
		login.SignInHost != "" && sameHost(realm, &url.URL{Host: login.SignInHost}) ||
		login.Host == "docker.io" && hostPort(realm) == "auth.docker.io:443"
}

func (c *Checker) Result(ref Ref) (Result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, ok := c.results[ref.key()]
	return res, ok
}

// Refresh asks about the images whose answer is due, within the budget.
// Whatever the budget does not reach keeps its previous answer and is first
// in line next time; a live query during a pass reads what is known.
func (c *Checker) Refresh(ctx context.Context, refs []Ref) {
	if !c.running.TryLock() {
		return
	}
	defer c.running.Unlock()
	ctx, cancel := context.WithTimeout(ctx, CheckBudget)
	defer cancel()

	now := c.now()
	if c.opts.Login != nil {
		refs = slices.DeleteFunc(slices.Clone(refs), func(r Ref) bool { return r.Domain != c.opts.Login.Host })
	}
	inUse := make(map[string]bool, len(refs))
	var due []Ref
	c.mu.Lock()
	for _, ref := range refs {
		if inUse[ref.key()] {
			continue
		}
		inUse[ref.key()] = true
		if res, ok := c.results[ref.key()]; !ok || !now.Before(res.due) {
			due = append(due, ref)
		}
	}
	for key := range c.results {
		if !inUse[key] {
			delete(c.results, key)
		}
	}
	c.mu.Unlock()

	work := make(chan Ref)
	var wg sync.WaitGroup
	for range checkers {
		wg.Go(func() {
			for ref := range work {
				c.check(ctx, ref)
			}
		})
	}
feed:
	for _, ref := range due {
		select {
		case work <- ref:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
}

func (c *Checker) check(ctx context.Context, ref Ref) {
	if c.isBlocked(ref.host()) {
		return
	}
	res := c.ask(ctx, ref)
	// Cut off by the budget or by shutdown says nothing about the registry.
	if ctx.Err() != nil {
		return
	}
	res.checkedAt = c.now()
	if res.failure != "" || res.tagsFailure != "" {
		res.due = res.checkedAt.Add(retryEvery)
	} else {
		res.due = res.checkedAt.Add(checkEvery + rand.N(checkSpread))
	}
	c.mu.Lock()
	c.results[ref.key()] = res
	c.mu.Unlock()
}

func (c *Checker) ask(ctx context.Context, ref Ref) Result {
	session := &registrySession{checker: c, ref: ref}
	digest, err := session.manifestDigest(ctx)
	if err != nil {
		return Result{failure: c.describe(ref, err)}
	}
	res := Result{digest: digest}
	if _, ok := parseVersionTag(ref.Tag); ok {
		tags, err := session.listTags(ctx)
		if err != nil {
			res.tagsFailure = "The tag is current, but newer versions could not be listed: " + c.describe(ref, err)
			return res
		}
		res.newerTag, res.newerInMajor = newerVersionTags(ref.Tag, tags)
	}
	return res
}

// Docker Hub answers the same for a private image and for one it has never
// heard of, which is what a local build looks like on the containerd store.
const refusedAnonymous = "The registry refused an anonymous check: the image is private, or was built locally."

const (
	refusedLogin      = "The registry refused the stored login."
	refusedLoginImage = "The stored registry login may not read this image, or the registry does not have it."
)

func (c *Checker) refused() string {
	if c.opts.Login != nil {
		return refusedLoginImage
	}
	return refusedAnonymous
}

// registryError carries a sentence fit for the console. Registries' own error
// text never reaches it: it would be unbounded text from a remote host.
type registryError struct {
	detail     string
	backoff    time.Duration
	retryAfter string
}

func (e *registryError) Error() string { return e.detail }

func (c *Checker) describe(ref Ref, err error) string {
	var re *registryError
	if errors.As(err, &re) {
		if re.backoff > 0 {
			c.block(ref.host(), re.backoff, re.retryAfter)
		}
		return re.detail
	}
	if c.opts.Explain != nil {
		if why := c.opts.Explain(err); why != "" {
			c.block(ref.host(), registryBackoff, "")
			return why
		}
	}
	// Failing to connect costs a timeout per image, so one down registry
	// would spend a host's whole budget.
	c.block(ref.host(), registryBackoff, "")
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return c.opts.Asker + " could not resolve the registry's name."
	}
	return c.opts.Asker + " could not reach the registry."
}

func (c *Checker) isBlocked(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now().Before(c.blocked[host])
}

func (c *Checker) block(host string, d time.Duration, retryAfter string) {
	if secs, err := strconv.Atoi(retryAfter); err == nil && secs > 0 {
		d = min(time.Duration(secs)*time.Second, registryMaxBackoff)
	}
	c.mu.Lock()
	c.blocked[host] = c.now().Add(d)
	c.mu.Unlock()
	c.logger.Info("leaving container registry alone for a while", "registry", host, "for", d)
}

// registrySession is the requests about one repository, sharing a token.
type registrySession struct {
	checker *Checker
	ref     Ref
	token   string
	basic   bool // the registry takes the login itself rather than a token
}

func (s *registrySession) url(path string) string {
	return "https://" + s.ref.host() + "/v2/" + s.ref.Repo + path
}

func (s *registrySession) do(ctx context.Context, method, target, accept string) (*http.Response, error) {
	send := func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, target, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if s.token != "" {
			req.Header.Set("Authorization", "Bearer "+s.token)
		} else if s.basic {
			req.SetBasicAuth(s.checker.opts.Login.Username, s.checker.opts.Login.Secret)
		}
		return s.checker.client.Do(req)
	}
	resp, err := send()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && s.token == "" && !s.basic {
		challenge := resp.Header.Get("WWW-Authenticate")
		resp.Body.Close()
		if scheme, _, _ := strings.Cut(challenge, " "); s.checker.opts.Login != nil && strings.EqualFold(scheme, "Basic") {
			s.basic = true
		} else if err := s.fetchToken(ctx, challenge); err != nil {
			return nil, err
		}
		if resp, err = send(); err != nil {
			return nil, err
		}
	}
	if resp.StatusCode == http.StatusOK {
		return resp, nil
	}
	defer resp.Body.Close()
	return nil, s.statusError(resp, s.basic)
}

// statusError reads a refusal. sentLogin says the login itself went with the
// request: a 401 is then about the login, and the registry is left alone
// for a while, because repeating a wrong password per image locks accounts.
func (s *registrySession) statusError(resp *http.Response, sentLogin bool) error {
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		if sentLogin && resp.StatusCode == http.StatusUnauthorized {
			return &registryError{detail: refusedLogin, backoff: retryEvery}
		}
		return &registryError{detail: s.checker.refused()}
	case http.StatusNotFound:
		return &registryError{detail: "The registry does not have this tag any more."}
	case http.StatusTooManyRequests:
		return &registryError{detail: "The registry's rate limit was reached; this will retry.", backoff: registryBackoff, retryAfter: resp.Header.Get("Retry-After")}
	}
	return &registryError{detail: fmt.Sprintf("The registry answered with status %d.", resp.StatusCode)}
}

// fetchToken follows the registry's Bearer challenge. The realm is the
// registry's to name, so it must be https, a login goes there only when
// maySignIn says so, and the answer is bounded like any other.
func (s *registrySession) fetchToken(ctx context.Context, challenge string) error {
	params, ok := parseBearerChallenge(challenge)
	if !ok {
		return &registryError{detail: s.checker.refused()}
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != "https" || realm.Host == "" {
		return &registryError{detail: "The registry asked for a sign-in somewhere other than https."}
	}
	login := s.checker.opts.Login
	if login != nil && !s.checker.maySignIn(realm) {
		return &registryError{detail: signInElsewhere(realm)}
	}
	q := realm.Query()
	if v := params["service"]; v != "" {
		q.Set("service", v)
	}
	q.Set("scope", "repository:"+s.ref.Repo+":pull")
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	if login != nil {
		req.SetBasicAuth(login.Username, login.Secret)
	}
	resp, err := s.checker.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return s.statusError(resp, login != nil)
	}
	var answer struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRegistryResponse)).Decode(&answer); err != nil {
		return &registryError{detail: "The registry's sign-in service gave an unreadable answer."}
	}
	s.token = answer.Token
	if s.token == "" {
		s.token = answer.AccessToken
	}
	if s.token == "" {
		return &registryError{detail: s.checker.refused()}
	}
	return nil
}

// signInElsewhere tells the operator which host the registry asked for, if
// that reads as one, so they can decide whether the login may go there.
func signInElsewhere(realm *url.URL) string {
	if !ValidHost(realm.Host) {
		return "The registry signs in at another host, whose name is not usable. The login was not sent."
	}
	return "The registry signs in at another host, " + strings.ToLower(realm.Host) + ", which this login is not for, so it was not sent. " +
		"If that is where this registry's users sign in, enter the login again and name it as the sign-in host."
}

// parseBearerChallenge reads: Bearer realm="https://...",service="...",scope="..."
func parseBearerChallenge(h string) (map[string]string, bool) {
	scheme, rest, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, false
	}
	params := map[string]string{}
	for _, m := range bearerParamRe.FindAllStringSubmatch(rest, -1) {
		params[strings.ToLower(m[1])] = m[2]
	}
	return params, params["realm"] != ""
}

var bearerParamRe = regexp.MustCompile(`([A-Za-z]+)="([^"]*)"`)

func (s *registrySession) manifestDigest(ctx context.Context) (string, error) {
	target := s.url("/manifests/" + s.ref.Tag)
	resp, err := s.do(ctx, http.MethodHead, target, manifestAccept)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if d := resp.Header.Get("Docker-Content-Digest"); imageDigestRe.MatchString(d) {
		return d, nil
	}
	// The header is optional. A digest is the hash of the manifest, so the
	// body gives the same answer at the cost of a counted pull.
	if resp, err = s.do(ctx, http.MethodGet, target, manifestAccept); err != nil {
		return "", err
	}
	defer resp.Body.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(resp.Body, maxRegistryResponse)); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// listTags reads up to maxTagPages pages. Repositories list tags in lexical
// order, so the bound could miss a newer tag only past 20,000 of them.
func (s *registrySession) listTags(ctx context.Context) ([]string, error) {
	base, err := url.Parse(s.url("/tags/list?n=" + strconv.Itoa(tagPageSize)))
	if err != nil {
		return nil, err
	}
	var tags []string
	next := base
	for range maxTagPages {
		page, link, err := s.tagPage(ctx, next.String())
		if err != nil {
			return nil, err
		}
		tags = append(tags, page...)
		target := nextLink(link)
		if target == "" {
			break
		}
		u, err := next.Parse(target)
		if err != nil || u.Host != base.Host || u.Scheme != "https" {
			break
		}
		next = u
	}
	return tags, nil
}

func (s *registrySession) tagPage(ctx context.Context, target string) ([]string, string, error) {
	resp, err := s.do(ctx, http.MethodGet, target, "")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	var page struct {
		Tags []string `json:"tags"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRegistryResponse)).Decode(&page); err != nil {
		return nil, "", &registryError{detail: "The registry's list of tags was not readable."}
	}
	return page.Tags, resp.Header.Get("Link"), nil
}

func nextLink(h string) string {
	for part := range strings.SplitSeq(h, ",") {
		target, params, ok := strings.Cut(part, ";")
		if !ok || !strings.Contains(params, `rel="next"`) {
			continue
		}
		target = strings.TrimSpace(target)
		if strings.HasPrefix(target, "<") && strings.HasSuffix(target, ">") {
			return target[1 : len(target)-1]
		}
	}
	return ""
}

// versionTag is a tag that reads as a version: v1.2.3, 16, 16.4-alpine.
type versionTag struct {
	prefix string
	nums   []int64
	first  string // the first number as written, for its length
	suffix string
}

var versionTagRe = regexp.MustCompile(`^(v?)([0-9]+(?:\.[0-9]+)*)(-[A-Za-z0-9._-]+)?$`)

func parseVersionTag(tag string) (versionTag, bool) {
	m := versionTagRe.FindStringSubmatch(tag)
	if m == nil {
		return versionTag{}, false
	}
	parts := strings.Split(m[2], ".")
	v := versionTag{prefix: m[1], suffix: m[3], first: parts[0]}
	for _, p := range parts {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return versionTag{}, false
		}
		v.nums = append(v.nums, n)
	}
	return v, true
}

// sameShape keeps comparisons to tags a person on the current one would
// treat as its successors. 16.4-alpine is not followed by 17 (another
// variant) or by 16.5.1-alpine (another precision); a plain 16 is not
// followed by a date-stamped 20240101 in the same repository.
func (v versionTag) sameShape(o versionTag) bool {
	return v.prefix == o.prefix && v.suffix == o.suffix && len(v.nums) == len(o.nums) && len(o.first) <= len(v.first)+1
}

func (v versionTag) newerThan(o versionTag) bool {
	for i := range v.nums {
		if v.nums[i] != o.nums[i] {
			return v.nums[i] > o.nums[i]
		}
	}
	return false
}

// newerVersionTags finds the highest tag of the same shape as current, and
// the highest with the same first number when that is a different tag.
func newerVersionTags(current string, tags []string) (newest, inMajor string) {
	cur, ok := parseVersionTag(current)
	if !ok {
		return "", ""
	}
	best, bestMajor := cur, cur
	for _, t := range tags {
		v, ok := parseVersionTag(t)
		if !ok || !cur.sameShape(v) || !v.newerThan(cur) {
			continue
		}
		if v.newerThan(best) {
			best, newest = v, t
		}
		if len(cur.nums) > 1 && v.nums[0] == cur.nums[0] && v.newerThan(bestMajor) {
			bestMajor, inMajor = v, t
		}
	}
	if inMajor == newest {
		inMajor = ""
	}
	return newest, inMajor
}

// DigestsInRepo keeps the digests from the image's own repository: an image
// tagged myapp:prod from a pull of nginx has only nginx's, which say nothing
// about myapp.
func DigestsInRepo(ref Ref, repoDigests []string) []string {
	var out []string
	for _, d := range repoDigests {
		r, err := ParseRef(d)
		if err == nil && r.Digest != "" && r.Domain == ref.Domain && r.Repo == ref.Repo {
			out = append(out, r.Digest)
		}
	}
	return out
}

// maxImageDigests bounds how many of an image's digests are reported.
const maxImageDigests = 8

// Rate writes a container's update status from what checker knows, given the
// digests its engine lists for the image. A nil checker is one turned off.
func Rate(info *proto.ContainerInfo, digests []string, checker *Checker) {
	info.Update = proto.ContainerNotChecked
	ref, err := ParseRef(info.Image)
	if err != nil {
		info.UpdateDetail = "The image has no name a registry could be asked about."
		return
	}
	if ref.Digest != "" {
		info.UpdateDetail = "Pinned by digest, so it does not change until the reference does."
		return
	}
	running := DigestsInRepo(ref, digests)
	if len(running) == 0 {
		info.UpdateDetail = "Built or loaded on this host, so there is no registry digest to compare."
		return
	}
	info.ImageDigest = running[0]
	if len(running) > 1 {
		info.ImageDigests = running[:min(len(running), maxImageDigests)]
	}
	if checker == nil {
		info.UpdateDetail = "Update checks are turned off for this endpoint, on the host or by a client profile."
		return
	}
	res, ok := checker.Result(ref)
	if !ok {
		info.UpdateDetail = "Not checked yet."
		return
	}
	res.Conclude(info, running)
}

// Conclude writes what the registry said onto a container that runs one of
// the digests in running.
func (res Result) Conclude(info *proto.ContainerInfo, running []string) {
	info.LatestDigest, info.NewerTag, info.NewerTagInMajor, info.UpdateDetail = "", "", "", ""
	info.CheckedAt = res.checkedAt.UTC().Format(time.RFC3339)
	if res.failure != "" {
		info.Update, info.UpdateDetail = proto.ContainerCheckFailed, res.failure
		return
	}
	info.LatestDigest, info.NewerTag, info.NewerTagInMajor = res.digest, res.newerTag, res.newerInMajor
	moved := !slices.Contains(running, res.digest)
	switch {
	case moved && res.newerTag != "":
		info.Update = proto.ContainerUpdateAvailable
		info.UpdateDetail = "This tag now points to a different image, and a newer version tag exists."
	case moved:
		info.Update = proto.ContainerUpdateAvailable
		info.UpdateDetail = "This tag now points to a different image."
	case res.newerTag != "":
		info.Update = proto.ContainerUpdateAvailable
		info.UpdateDetail = "A newer version tag exists."
	case res.tagsFailure != "":
		// The digest matches, but a pinned version's real question is
		// whether a newer tag exists, and that went unanswered.
		info.Update, info.UpdateDetail = proto.ContainerCheckFailed, res.tagsFailure
	default:
		info.Update = proto.ContainerUpToDate
	}
}

// Failure is why the last answer about an image was no answer, or "".
func (res Result) Failure() string { return cmp.Or(res.failure, res.tagsFailure) }

// CheckedAt is when the registry was last asked about the image.
func (res Result) CheckedAt() time.Time { return res.checkedAt }
