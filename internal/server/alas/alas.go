// Package alas matches Amazon Linux 2023 packages against Amazon's own
// advisories, which OSV does not have. They come from the updateinfo.xml of
// the distribution's repository, the file dnf reads its advisories from: some
// 3 MB compressed, free to fetch, and named with its checksum in the
// repository's index.
package alas

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/server/rpmver"
)

const (
	// Release is the only one matched: Amazon Linux 2 has reached the end of
	// its support, and spreads its packages over dozens of repositories.
	Release = "2023"

	host       = "https://cdn.amazonlinux.com/"
	mirrorList = host + "al2023/core/mirrors/latest/x86_64/mirror.list"

	maxIndex      = 1 << 20
	maxCompressed = 64 << 20
	maxXML        = 512 << 20
	maxAdvisories = 100_000
	maxPackages   = 5_000_000
)

var httpClient = &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if !strings.HasPrefix(r.URL.String(), host) || len(via) > 5 {
		return errors.New("redirected away from Amazon's repository")
	}
	return nil
}}

// Advisory is one of Amazon's security advisories.
type Advisory struct {
	ID       string
	Severity string // critical, high, medium, low or ""
	Summary  string
	CVEIDs   []string
}

// Finding is an advisory an installed package does not have the fix of.
type Finding struct {
	*Advisory
	Fixed string // the first version with the fix
}

type fix struct {
	advisory *Advisory
	version  string
}

// Index answers for installed packages. The zero value has no advisories.
type Index struct {
	mu        sync.RWMutex
	fixes     map[string][]fix
	fetchedAt time.Time
}

// Age is how long ago the advisories were fetched, and very long when they
// never were.
func (ix *Index) Age() time.Duration {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return time.Since(ix.fetchedAt)
}

// Loaded reports whether there are advisories to match against.
func (ix *Index) Loaded() bool {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return len(ix.fixes) > 0
}

// Lookup lists what an installed package, by its own name and
// [epoch:]version-release, is still open to.
func (ix *Index) Lookup(name, version string) []Finding {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	var out []Finding
	for _, f := range ix.fixes[name] {
		if rpmver.Compare(version, f.version) < 0 {
			out = append(out, Finding{f.advisory, f.version})
		}
	}
	return out
}

// Refresh fetches the current advisories. On an error the ones from before
// stay.
func (ix *Index) Refresh(ctx context.Context) error {
	list, err := get(ctx, mirrorList, maxIndex)
	if err != nil {
		return err
	}
	base, _, _ := strings.Cut(strings.TrimSpace(string(list)), "\n")
	base = strings.TrimSuffix(strings.TrimSpace(base), "/") + "/"
	if !strings.HasPrefix(base, host) {
		return errors.New("Amazon's mirror list names another host")
	}
	index, err := get(ctx, base+"repodata/repomd.xml", maxIndex)
	if err != nil {
		return err
	}
	var repo struct {
		Data []struct {
			Type     string `xml:"type,attr"`
			Checksum struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"checksum"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	if err := xml.Unmarshal(index, &repo); err != nil {
		return fmt.Errorf("Amazon's repository index: %w", err)
	}
	for _, d := range repo.Data {
		if d.Type != "updateinfo" {
			continue
		}
		if strings.Contains(d.Location.Href, "..") || strings.Contains(d.Location.Href, ":") {
			return errors.New("Amazon's repository index names a file elsewhere")
		}
		packed, err := get(ctx, base+d.Location.Href, maxCompressed)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(packed); d.Checksum.Type != "sha256" || hex.EncodeToString(sum[:]) != strings.TrimSpace(d.Checksum.Value) {
			return errors.New("Amazon's advisories do not match their checksum")
		}
		zr, err := gzip.NewReader(bytes.NewReader(packed))
		if err != nil {
			return fmt.Errorf("Amazon's advisories: %w", err)
		}
		fixes, err := parse(io.LimitReader(zr, maxXML))
		if err != nil {
			return fmt.Errorf("Amazon's advisories: %w", err)
		}
		if len(fixes) == 0 {
			return errors.New("Amazon's advisories are empty")
		}
		ix.mu.Lock()
		ix.fixes, ix.fetchedAt = fixes, time.Now()
		ix.mu.Unlock()
		return nil
	}
	return errors.New("Amazon's repository index has no advisories")
}

func get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mustra")
	resp, err := httpClient.Do(req)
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

var (
	idRe  = regexp.MustCompile(`^ALAS[A-Z0-9]*-[0-9]{4}-[0-9]{1,6}$`)
	cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{1,12}$`)
)

var severities = map[string]string{"critical": "critical", "important": "high", "medium": "medium", "low": "low"}

// parse reads the advisories one at a time: together they are ten times the
// size of what is kept.
func parse(r io.Reader) (map[string][]fix, error) {
	dec := xml.NewDecoder(bufio.NewReader(r))
	out := map[string][]fix{}
	advisories, packages := 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "update" {
			continue
		}
		var u struct {
			Type       string `xml:"type,attr"`
			ID         string `xml:"id"`
			Severity   string `xml:"severity"`
			References []struct {
				ID string `xml:"id,attr"`
			} `xml:"references>reference"`
			Packages []struct {
				Name    string `xml:"name,attr"`
				Epoch   string `xml:"epoch,attr"`
				Version string `xml:"version,attr"`
				Release string `xml:"release,attr"`
			} `xml:"pkglist>collection>package"`
		}
		if err := dec.DecodeElement(&u, &start); err != nil {
			return nil, err
		}
		if u.ID = strings.TrimSpace(u.ID); u.Type != "security" || !idRe.MatchString(u.ID) {
			continue
		}
		if advisories, packages = advisories+1, packages+len(u.Packages); advisories > maxAdvisories || packages > maxPackages {
			return nil, errors.New("more advisories than expected")
		}
		a := &Advisory{ID: u.ID, Severity: severities[strings.ToLower(strings.TrimSpace(u.Severity))]}
		for _, ref := range u.References {
			if cveRe.MatchString(ref.ID) && !slices.Contains(a.CVEIDs, ref.ID) {
				a.CVEIDs = append(a.CVEIDs, ref.ID)
			}
		}
		// Each architecture is listed, mostly with the same version. Where
		// one was built again later, the older has the fix as well.
		oldest := map[string]string{}
		subject := ""
		for _, p := range u.Packages {
			if p.Name == "" || p.Version == "" || p.Release == "" || strings.HasSuffix(p.Name, "-debuginfo") || strings.HasSuffix(p.Name, "-debugsource") {
				continue
			}
			v := p.Version + "-" + p.Release
			if p.Epoch != "" && p.Epoch != "0" {
				v = p.Epoch + ":" + v
			}
			if had, ok := oldest[p.Name]; !ok || rpmver.Compare(v, had) < 0 {
				oldest[p.Name] = v
			}
			if subject == "" || len(p.Name) < len(subject) {
				subject = p.Name
			}
		}
		a.Summary = "Security update for " + subject
		for name, v := range oldest {
			out[name] = append(out[name], fix{a, v})
		}
	}
}
