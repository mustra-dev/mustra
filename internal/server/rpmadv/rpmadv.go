// Package rpmadv matches rpm packages against advisories that OSV does not
// have, from where each distribution publishes its own: the updateinfo.xml of
// Amazon Linux 2023's and Oracle Linux's repositories (the file dnf reads), and
// Bodhi, Fedora's update system, for Fedora and EPEL.
//
// Fedora has an updateinfo.xml too, but it only lists the update each package
// is at now. A security update followed by an ordinary one is gone from it, and
// a host that has neither would look clean: at the end of 2026 that hid a
// quarter of EPEL 9's packages with security fixes. Bodhi keeps every update.
package rpmadv

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/server/rpmver"
)

const (
	maxAge  = 24 * time.Hour   // how old advisories get before they are fetched again
	retryIn = 10 * time.Minute // after a failure

	maxSaved      = 512 << 20
	maxAdvisories = 100_000
	maxPackages   = 5_000_000
	maxFixes      = 10_000 // of one advisory
	maxCVEs       = 5_000  // of one advisory; a kernel's has hundreds
)

// Advisory is one security advisory.
type Advisory struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity,omitempty"` // critical, high, medium, low or ""
	Summary  string   `json:"summary"`
	CVEIDs   []string `json:"cves,omitempty"`
	Fixes    []Fix    `json:"fixes"`
	// Branch is the minor release of EPEL 10 it was published for.
	Branch int `json:"branch,omitempty"`
}

// Fix is the first version of a package with the fix, in one module stream.
type Fix struct {
	Package string `json:"package"`
	Version string `json:"version"` // [epoch:]version-release
	Module  string `json:"module,omitempty"`
}

// Finding is an advisory an installed package does not have the fix of.
type Finding struct {
	*Advisory
	Fixed, Module string
}

// Store keeps what was fetched, so that neither a restart nor an outage of a
// source loses it.
type Store interface {
	LoadAdvisoryFeed(ctx context.Context, name string) (data []byte, fetchedAt time.Time, err error) // no data when there is none
	SaveAdvisoryFeed(ctx context.Context, name string, data []byte, fetchedAt time.Time) error
}

// Index answers for installed packages. The zero value has no advisories.
//
// An ecosystem names what a package is looked up under. It is made of the feeds
// it needs: "Oracle Linux:9:x86_64" and "Fedora:44" are one each, "EPEL:10.3"
// is what "EPEL:10" has for that minor release, and "EPEL:9/Oracle
// Linux:9:x86_64" is Oracle's rebuild of EPEL.
type Index struct {
	Store Store

	mu    sync.RWMutex
	feeds map[string]*feed
	bodhi sync.Mutex // one request at a time: its answers are slow to make
}

type feed struct {
	saved
	byPackage map[string][]fixRef
	known     map[string]bool
	fetchedAt time.Time
	triedAt   time.Time
}

type saved struct {
	Advisories []Advisory `json:"advisories"`
	// Known are the source packages that updates of any kind were published
	// for (updateinfo only).
	Known []string `json:"known,omitempty"`
	// Through is up to when each Bodhi release was read.
	Through map[string]time.Time `json:"through,omitempty"`
}

type fixRef struct{ advisory, fix int }

var feedRe = regexp.MustCompile(`^(Amazon Linux:2023|Oracle Linux:(8|9|10):(x86_64|aarch64)|Fedora:[0-9]{2,3}|EPEL:[0-9]{1,2})$`)

// Has reports an ecosystem of this package rather than OSV's.
func Has(ecosystem string) bool { return len(Feeds(ecosystem)) > 0 }

// Feeds lists the feeds an ecosystem is made of.
func Feeds(ecosystem string) []string {
	var out []string
	for _, part := range strings.Split(ecosystem, "/") {
		if strings.HasPrefix(part, "EPEL:") {
			part, _, _ = strings.Cut(part, ".")
		}
		if !feedRe.MatchString(part) {
			return nil
		}
		out = append(out, part)
	}
	return out
}

// Loaded reports whether there are advisories to match an ecosystem against.
func (ix *Index) Loaded(ecosystem string) bool {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	feeds := Feeds(ecosystem)
	for _, name := range feeds {
		if f := ix.feeds[name]; f == nil || len(f.Advisories) == 0 {
			return false
		}
	}
	return len(feeds) > 0
}

// FetchedAt is when an ecosystem's advisories were last fetched, the zero time
// when some never were.
func (ix *Index) FetchedAt(ecosystem string) time.Time {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	var oldest time.Time
	for i, name := range Feeds(ecosystem) {
		f := ix.feeds[name]
		if f == nil {
			return time.Time{}
		}
		if i == 0 || f.fetchedAt.Before(oldest) {
			oldest = f.fetchedAt
		}
	}
	return oldest
}

// Stale reports a feed to be fetched, after reading what was stored of it.
func (ix *Index) Stale(ctx context.Context, name string) (bool, error) {
	ix.mu.RLock()
	f := ix.feeds[name]
	ix.mu.RUnlock()
	var err error
	if f == nil {
		if f, err = ix.load(ctx, name); err == nil {
			ix.mu.Lock()
			if ix.feeds == nil {
				ix.feeds = map[string]*feed{}
			}
			if had := ix.feeds[name]; had != nil {
				f = had
			}
			ix.feeds[name] = f
			ix.mu.Unlock()
		} else {
			return true, err
		}
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return time.Since(f.fetchedAt) > maxAge && time.Since(f.triedAt) > retryIn, nil
}

func (ix *Index) load(ctx context.Context, name string) (*feed, error) {
	if ix.Store == nil {
		return &feed{}, nil
	}
	data, at, err := ix.Store.LoadAdvisoryFeed(ctx, name)
	if err != nil || len(data) == 0 {
		return &feed{}, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	var s saved
	if err := json.NewDecoder(io.LimitReader(zr, maxSaved)).Decode(&s); err != nil {
		return nil, err
	}
	return newFeed(s, at), nil
}

func newFeed(s saved, at time.Time) *feed {
	f := &feed{saved: s, byPackage: map[string][]fixRef{}, known: map[string]bool{}, fetchedAt: at}
	for i, a := range s.Advisories {
		for j, fix := range a.Fixes {
			f.byPackage[fix.Package] = append(f.byPackage[fix.Package], fixRef{i, j})
		}
	}
	for _, name := range s.Known {
		f.known[name] = true
	}
	return f
}

// Refresh fetches a feed. On an error what was known stays.
func (ix *Index) Refresh(ctx context.Context, name string) error {
	if !feedRe.MatchString(name) {
		return fmt.Errorf("no advisories are known for %q", name)
	}
	ix.mu.Lock()
	if ix.feeds == nil {
		ix.feeds = map[string]*feed{}
	}
	if ix.feeds[name] == nil {
		ix.feeds[name] = &feed{}
	}
	ix.feeds[name].triedAt = time.Now()
	before := ix.feeds[name].saved
	ix.mu.Unlock()

	var now saved
	var err error
	if kind, rest, _ := strings.Cut(name, ":"); kind == "Fedora" || kind == "EPEL" {
		ix.bodhi.Lock()
		now, err = fetchBodhi(ctx, kind, rest, before)
		ix.bodhi.Unlock()
	} else {
		now, err = fetchUpdateinfo(ctx, kind, rest)
	}
	if err == nil && len(now.Advisories) == 0 {
		err = errors.New("it has no advisories")
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	f := newFeed(now, time.Now())
	ix.mu.Lock()
	ix.feeds[name] = f
	ix.mu.Unlock()
	if ix.Store == nil {
		return nil
	}
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if err := errors.Join(json.NewEncoder(zw).Encode(now), zw.Close()); err != nil {
		return err
	}
	return ix.Store.SaveAdvisoryFeed(ctx, name, packed.Bytes(), f.fetchedAt)
}

// Lookup lists what an installed package is still open to. The name is the
// package's own for Amazon and Oracle, and its source package's for Fedora and
// EPEL; the version is [epoch:]version-release.
func (ix *Index) Lookup(ecosystem, name, version string) []Finding {
	feeds := Feeds(ecosystem)
	if len(feeds) == 0 {
		return nil
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	// Oracle's own package of a name is not a rebuild of EPEL's.
	for _, other := range feeds[1:] {
		if f := ix.feeds[other]; f == nil || f.known[name] {
			return nil
		}
	}
	f := ix.feeds[feeds[0]]
	if f == nil {
		return nil
	}
	first, last := branches(ecosystem, version)
	var out []Finding
	for _, ref := range f.byPackage[name] {
		a := &f.Advisories[ref.advisory]
		fix := a.Fixes[ref.fix]
		if a.Branch < first || a.Branch > last || !sameKernelLine(name, version, fix.Version) || rpmver.Compare(version, fix.Version) >= 0 {
			continue
		}
		out = append(out, Finding{a, fix.Version, fix.Module})
	}
	return out
}

// KernelLine reports whether any advisory is about the line of Oracle's own
// kernel that a package is from.
func (ix *Index) KernelLine(ecosystem, name, version string) bool {
	if !strings.HasPrefix(name, uek) {
		return true
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for _, feed := range Feeds(ecosystem) {
		if f := ix.feeds[feed]; f != nil && slices.ContainsFunc(f.byPackage[name], func(r fixRef) bool {
			return sameKernelLine(name, version, f.Advisories[r.advisory].Fixes[r.fix].Version)
		}) {
			return true
		}
	}
	return false
}

const uek = "kernel-uek"

// sameKernelLine keeps the releases of Oracle's own kernel apart. Several are
// maintained side by side for one distribution release, each on an upstream
// version of its own: 5.15 does not need the fix for 6.12.
func sameKernelLine(name, a, b string) bool {
	if !strings.HasPrefix(name, uek) {
		return true
	}
	_, va, _ := rpmver.Split(a)
	_, vb, _ := rpmver.Split(b)
	return va == vb
}

var builtForRe = regexp.MustCompile(`\.el10_([0-9]{1,2})(\.|\+|$)`)

const lastBranch = 99

// branches are the minor releases of EPEL 10 whose updates a package needs.
// Each has its own, starting out with what the one before had: from the one
// the package was built for up to the host's.
func branches(ecosystem, version string) (first, last int) {
	epel, _, _ := strings.Cut(ecosystem, "/")
	rest, ok := strings.CutPrefix(epel, "EPEL:10")
	if !ok {
		return 0, 0
	}
	last = lastBranch // CentOS Stream is ahead of every minor release
	if n, err := strconv.Atoi(strings.TrimPrefix(rest, ".")); err == nil {
		last = n
	}
	if m := builtForRe.FindStringSubmatch(version); m != nil {
		first, _ = strconv.Atoi(m[1])
	}
	return first, last
}

var client = &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host || len(via) > 5 {
		return errors.New("redirected away from the advisories' host")
	}
	return nil
}}

func get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mustra")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("%s is larger than expected", url)
	}
	return data, err
}

// URL is an advisory's page at its distributor, "" for one of another source.
func URL(id string) string {
	switch {
	case amazonIDRe.MatchString(id):
		return "https://alas.aws.amazon.com/AL2023/" + id + ".html"
	case oracleIDRe.MatchString(id):
		return "https://linux.oracle.com/errata/" + id + ".html"
	case bodhiIDRe.MatchString(id):
		return bodhiHost + "updates/" + id
	}
	return ""
}

// Publisher names whose advisory an ID is.
func Publisher(id string) string {
	switch {
	case amazonIDRe.MatchString(id):
		return "Amazon Linux"
	case oracleIDRe.MatchString(id):
		return "Oracle Linux"
	case bodhiIDRe.MatchString(id):
		return "Fedora"
	}
	return ""
}

func addCVEs(to []string, text string) []string {
	for _, cve := range cveRe.FindAllString(text, maxCVEs) {
		if len(to) < maxCVEs && !slices.Contains(to, cve) {
			to = append(to, cve)
		}
	}
	return to
}

var cveRe = regexp.MustCompile(`\bCVE-[0-9]{4}-[0-9]{4,12}\b`)
