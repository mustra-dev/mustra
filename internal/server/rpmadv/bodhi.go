package rpmadv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/server/rpmver"
)

const (
	bodhiHost = "https://bodhi.fedoraproject.org/"

	bodhiRows     = 100
	maxBodhiPages = 200
	maxBodhiPage  = 64 << 20
	// bodhiOverlap is read again each time, for updates that were being
	// pushed the last time.
	bodhiOverlap = 3 * 24 * time.Hour
)

var (
	bodhiIDRe      = regexp.MustCompile(`^FEDORA(-EPEL)?-[0-9]{4}-[0-9a-f]{6,16}$`)
	bodhiReleaseRe = regexp.MustCompile(`^EPEL-10\.([0-9]{1,2})$`)
	packageNameRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,199}$`)
	rpmVersionRe   = regexp.MustCompile(`^[A-Za-z0-9_.+~^]{1,120}$`)
)

var bodhiSeverities = map[string]string{"urgent": "critical", "high": "high", "medium": "medium", "low": "low"}

// fetchBodhi reads the security updates of a Fedora or EPEL release: all of
// them the first time, afterwards what was pushed since.
func fetchBodhi(ctx context.Context, kind, version string, before saved) (saved, error) {
	releases := []string{"F" + version}
	if kind == "EPEL" {
		releases = []string{"EPEL-" + version}
	}
	if kind == "EPEL" && version == "10" {
		var err error
		if releases, err = epel10Releases(ctx); err != nil {
			return saved{}, err
		}
	}
	byID := map[string]Advisory{}
	for _, a := range before.Advisories {
		byID[a.ID] = a
	}
	now := saved{Through: map[string]time.Time{}}
	for _, release := range releases {
		updates, through, err := bodhiUpdates(ctx, release, before.Through[release])
		if err != nil {
			return saved{}, err
		}
		for _, a := range updates {
			byID[a.ID] = a
		}
		if len(byID) > maxAdvisories {
			return saved{}, errors.New("more updates than expected")
		}
		if now.Through[release] = through; through.IsZero() {
			delete(now.Through, release) // nothing yet
		}
	}
	for _, a := range byID {
		now.Advisories = append(now.Advisories, a)
	}
	slices.SortFunc(now.Advisories, func(a, b Advisory) int { return strings.Compare(a.ID, b.ID) })
	return now, nil
}

// epel10Releases lists the minor releases of EPEL 10, which come twice a year.
func epel10Releases(ctx context.Context) ([]string, error) {
	data, err := get(ctx, bodhiHost+"releases/?rows_per_page=100&name="+url.QueryEscape("EPEL-10.%"), maxBodhiPage)
	if err != nil {
		return nil, err
	}
	var list struct {
		Releases []struct {
			Name string `json:"name"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("Fedora's releases: %w", err)
	}
	var out []string
	for _, r := range list.Releases {
		if bodhiReleaseRe.MatchString(r.Name) && !slices.Contains(out, r.Name) {
			out = append(out, r.Name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("Fedora lists no releases of EPEL 10")
	}
	return out, nil
}

func bodhiUpdates(ctx context.Context, release string, since time.Time) ([]Advisory, time.Time, error) {
	query := url.Values{"releases": {release}, "type": {"security"}, "status": {"stable"}, "rows_per_page": {strconv.Itoa(bodhiRows)}}
	if !since.IsZero() {
		query.Set("pushed_since", since.Add(-bodhiOverlap).Format("2006-01-02"))
	}
	through := since
	seen := map[string]bool{}
	var out []Advisory
	total := -1
	for page := 1; ; page++ {
		query.Set("page", strconv.Itoa(page))
		var p bodhiPage
		var err error
		for attempt := 0; attempt < 3; attempt++ { // it is often busy
			var data []byte
			if data, err = get(ctx, bodhiHost+"updates/?"+query.Encode(), maxBodhiPage); err == nil {
				p, err = parseBodhi(data)
			}
			if err == nil || ctx.Err() != nil {
				break
			}
		}
		if err != nil {
			return nil, time.Time{}, err
		}
		if total < 0 {
			total = p.total
		}
		for _, id := range p.ids {
			seen[id] = true
		}
		out = append(out, p.advisories...)
		if p.pushed.After(through) {
			through = p.pushed
		}
		if page >= p.pages {
			break
		}
		if page == maxBodhiPages {
			return nil, time.Time{}, errors.New("Fedora lists more updates than expected")
		}
	}
	// One that is pushed meanwhile moves the others down a place, so they are
	// seen twice rather than missed.
	if len(seen) < total {
		return nil, time.Time{}, fmt.Errorf("Fedora lists %d updates of %s and sent %d", total, release, len(seen))
	}
	return out, through, nil
}

type bodhiPage struct {
	advisories   []Advisory
	ids          []string
	pages, total int
	pushed       time.Time // the latest
}

// parseBodhi reads one page of updates. What is not a security update that was
// released is left out, so are builds that are not rpm packages.
func parseBodhi(data []byte) (bodhiPage, error) {
	var in struct {
		Updates []struct {
			ID       string `json:"updateid"`
			Type     string `json:"type"`
			Status   string `json:"status"`
			Severity string `json:"severity"`
			Notes    string `json:"notes"`
			Pushed   string `json:"date_pushed"`
			Release  struct {
				Name string `json:"name"`
			} `json:"release"`
			Builds []struct {
				NVR   string `json:"nvr"`
				Type  string `json:"type"`
				Epoch *int64 `json:"epoch"`
			} `json:"builds"`
			Bugs []struct {
				Title string `json:"title"`
			} `json:"bugs"`
		} `json:"updates"`
		Pages int `json:"pages"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return bodhiPage{}, fmt.Errorf("Fedora's updates: %w", err)
	}
	out := bodhiPage{pages: in.Pages, total: in.Total}
	for _, u := range in.Updates {
		out.ids = append(out.ids, u.ID)
		if at, err := time.Parse(time.DateTime, u.Pushed); err == nil && at.After(out.pushed) && at.Before(time.Now().Add(24*time.Hour)) {
			out.pushed = at
		}
		if !bodhiIDRe.MatchString(u.ID) || u.Type != "security" || u.Status != "stable" {
			continue
		}
		a := Advisory{ID: u.ID, Severity: bodhiSeverities[u.Severity]}
		if m := bodhiReleaseRe.FindStringSubmatch(u.Release.Name); m != nil {
			a.Branch, _ = strconv.Atoi(m[1])
		}
		for _, b := range u.Builds {
			name, version, ok := splitNVR(b.NVR)
			if b.Type != "rpm" || !ok {
				continue
			}
			if b.Epoch != nil && *b.Epoch > 0 {
				version = strconv.FormatInt(*b.Epoch, 10) + ":" + version
			}
			if err := a.addFix(Fix{Package: name, Version: version}); err != nil {
				return bodhiPage{}, err
			}
		}
		if len(a.Fixes) == 0 {
			continue
		}
		// The bugs it closes name the flaws. Its notes can also mention ones
		// that it does not fix, so they only count without any.
		for _, b := range u.Bugs {
			a.CVEIDs = addCVEs(a.CVEIDs, b.Title)
		}
		if len(a.CVEIDs) == 0 {
			a.CVEIDs = addCVEs(nil, u.Notes)
		}
		names := make([]string, 0, 3)
		for _, f := range a.Fixes[:min(len(a.Fixes), 3)] {
			names = append(names, f.Package)
		}
		if a.Summary = "Security update for " + strings.Join(names, ", "); len(a.Fixes) > 3 {
			a.Summary += fmt.Sprintf(" and %d more", len(a.Fixes)-3)
		}
		out.advisories = append(out.advisories, a)
	}
	return out, nil
}

func splitNVR(nvr string) (name, version string, ok bool) {
	i := strings.LastIndexByte(nvr, '-')
	if i <= 0 {
		return "", "", false
	}
	j := strings.LastIndexByte(nvr[:i], '-')
	if j <= 0 || !packageNameRe.MatchString(nvr[:j]) || !rpmVersionRe.MatchString(nvr[j+1:i]) || !rpmVersionRe.MatchString(nvr[i+1:]) {
		return "", "", false
	}
	return nvr[:j], nvr[j+1:], true
}

// addFix keeps the oldest version of a package in each module stream: where
// one was built again later, or for another architecture, the older has the
// fix as well.
func (a *Advisory) addFix(f Fix) error {
	for i, had := range a.Fixes {
		if had.Package == f.Package && had.Module == f.Module {
			if rpmver.Compare(f.Version, had.Version) < 0 {
				a.Fixes[i].Version = f.Version
			}
			return nil
		}
	}
	if len(a.Fixes) >= maxFixes {
		return fmt.Errorf("%s lists more packages than expected", a.ID)
	}
	a.Fixes = append(a.Fixes, f)
	return nil
}
