package rpmadv

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

const (
	amazonHost       = "https://cdn.amazonlinux.com/"
	amazonMirrorList = amazonHost + "al2023/core/mirrors/latest/x86_64/mirror.list"
	oracleRepos      = "https://yum.oracle.com/repo/OracleLinux/OL"

	maxIndex      = 1 << 20
	maxCompressed = 64 << 20
	maxXML        = 512 << 20
)

var (
	amazonIDRe = regexp.MustCompile(`^ALAS[A-Z0-9]*-[0-9]{4}-[0-9]{1,6}$`)
	// Some kernel updates are published as security ones with a bug fix's ID.
	oracleIDRe = regexp.MustCompile(`^EL[SBE]A-[0-9]{4}-[0-9]{1,8}(-[0-9]{1,3})?$`)
	moduleRe   = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,100}$`)
)

var severities = map[string]string{"critical": "critical", "important": "high", "moderate": "medium", "medium": "medium", "low": "low"}

// oracleRepositories are the ones an Oracle Linux host gets its packages from,
// the lines of Oracle's own kernel included. An advisory is in the updateinfo
// of each repository that has packages of it, with only those.
func oracleRepositories(release, arch string) []string {
	repos := []string{"baseos/latest", "appstream", "codeready/builder", "addons"}
	switch {
	case release == "8" && arch == "x86_64":
		return append(repos, "UEKR6", "UEKR7")
	case release == "8":
		return append(repos, "UEKR7")
	case release == "9":
		return append(repos, "UEKR7", "UEKR8")
	}
	return append(repos, "UEKR8")
}

// fetchUpdateinfo reads the advisories of a distribution's repositories.
func fetchUpdateinfo(ctx context.Context, distribution, release string) (saved, error) {
	c := newCollector(amazonIDRe, "")
	var bases []string
	if distribution == "Oracle Linux" {
		version, arch, _ := strings.Cut(release, ":")
		c = newCollector(oracleIDRe, arch)
		for _, repo := range oracleRepositories(version, arch) {
			bases = append(bases, oracleRepos+version+"/"+repo+"/"+arch+"/")
		}
	} else {
		list, err := get(ctx, amazonMirrorList, maxIndex)
		if err != nil {
			return saved{}, err
		}
		base, _, _ := strings.Cut(strings.TrimSpace(string(list)), "\n")
		base = strings.TrimSuffix(strings.TrimSpace(base), "/") + "/"
		if !strings.HasPrefix(base, amazonHost) {
			return saved{}, errors.New("the mirror list names another host")
		}
		bases = []string{base}
	}
	for _, base := range bases {
		if err := c.fetch(ctx, base); err != nil {
			return saved{}, fmt.Errorf("%s: %w", base, err)
		}
	}
	return c.result(), nil
}

// fetch reads the updateinfo of the repository at base, whose index names the
// file with its checksum.
func (c *collector) fetch(ctx context.Context, base string) error {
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
		return fmt.Errorf("the repository's index: %w", err)
	}
	for _, d := range repo.Data {
		if d.Type != "updateinfo" {
			continue
		}
		if strings.Contains(d.Location.Href, "..") || strings.Contains(d.Location.Href, ":") {
			return errors.New("the repository's index names a file elsewhere")
		}
		packed, err := get(ctx, base+d.Location.Href, maxCompressed)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(packed); d.Checksum.Type != "sha256" || hex.EncodeToString(sum[:]) != strings.TrimSpace(d.Checksum.Value) {
			return errors.New("the advisories do not match their checksum")
		}
		zr, err := gzip.NewReader(bytes.NewReader(packed))
		if err != nil {
			return err
		}
		// Reading stops with an error at the limit: XML cut short is not valid.
		return c.parse(io.LimitReader(zr, maxXML))
	}
	return errors.New("the repository's index has no advisories")
}

// collector puts the advisories of several repositories together.
type collector struct {
	id       *regexp.Regexp
	arch     string // "" takes every one
	byID     map[string]*Advisory
	known    map[string]bool
	packages int
}

func newCollector(id *regexp.Regexp, arch string) *collector {
	return &collector{id: id, arch: arch, byID: map[string]*Advisory{}, known: map[string]bool{}}
}

func (c *collector) result() saved {
	var out saved
	for _, a := range c.byID {
		if len(a.Fixes) == 0 {
			continue
		}
		if a.Summary == "" {
			a.Summary = "Security update for " + slices.MinFunc(a.Fixes, func(x, y Fix) int {
				return cmp.Or(cmp.Compare(len(x.Package), len(y.Package)), strings.Compare(x.Package, y.Package))
			}).Package
		}
		out.Advisories = append(out.Advisories, *a)
	}
	slices.SortFunc(out.Advisories, func(a, b Advisory) int { return strings.Compare(a.ID, b.ID) })
	for name := range c.known {
		out.Known = append(out.Known, name)
	}
	slices.Sort(out.Known)
	return out
}

// parse reads the advisories one at a time: together they are ten times the
// size of what is kept.
func (c *collector) parse(r io.Reader) error {
	dec := xml.NewDecoder(bufio.NewReader(r))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "update" {
			continue
		}
		var u struct {
			Type       string `xml:"type,attr"`
			ID         string `xml:"id"`
			Title      string `xml:"title"`
			Severity   string `xml:"severity"`
			References []struct {
				ID string `xml:"id,attr"`
			} `xml:"references>reference"`
			Collections []struct {
				Module struct {
					Name   string `xml:"name,attr"`
					Stream string `xml:"stream,attr"`
				} `xml:"module"`
				Packages []struct {
					Name    string `xml:"name,attr"`
					Epoch   string `xml:"epoch,attr"`
					Version string `xml:"version,attr"`
					Release string `xml:"release,attr"`
					Arch    string `xml:"arch,attr"`
				} `xml:"package"`
			} `xml:"pkglist>collection"`
		}
		if err := dec.DecodeElement(&u, &start); err != nil {
			return err
		}
		u.ID = strings.TrimSpace(u.ID)
		security := u.Type == "security" && c.id.MatchString(u.ID)
		var a *Advisory
		if security {
			if a = c.byID[u.ID]; a == nil {
				a = &Advisory{ID: u.ID, Severity: severities[strings.ToLower(strings.TrimSpace(u.Severity))]}
				c.byID[u.ID] = a
			}
			if title := strings.Join(strings.Fields(u.Title), " "); a.Summary == "" && c.id == oracleIDRe && len(title) < 300 {
				a.Summary = title
			}
			for _, ref := range u.References {
				a.CVEIDs = addCVEs(a.CVEIDs, ref.ID)
			}
		}
		for _, col := range u.Collections {
			module := ""
			if moduleRe.MatchString(col.Module.Name) && moduleRe.MatchString(col.Module.Stream) {
				module = col.Module.Name + ":" + col.Module.Stream
			}
			if c.packages += len(col.Packages); c.packages > maxPackages || len(c.byID) > maxAdvisories {
				return errors.New("more advisories than expected")
			}
			for _, p := range col.Packages {
				if !packageNameRe.MatchString(p.Name) || !rpmVersionRe.MatchString(p.Version) || !rpmVersionRe.MatchString(p.Release) {
					continue
				}
				if p.Arch == "src" {
					c.known[p.Name] = true
					continue
				}
				if !security || strings.HasSuffix(p.Name, "-debuginfo") || strings.HasSuffix(p.Name, "-debugsource") ||
					c.arch != "" && p.Arch != c.arch && p.Arch != "noarch" {
					continue
				}
				version := p.Version + "-" + p.Release
				if e := strings.TrimLeft(p.Epoch, "0"); e != "" && strings.Trim(e, "0123456789") == "" {
					version = e + ":" + version
				}
				if err := a.addFix(Fix{Package: p.Name, Version: version, Module: module}); err != nil {
					return err
				}
			}
		}
	}
}
