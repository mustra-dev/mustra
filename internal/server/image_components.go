package server

import (
	"cmp"
	"context"
	"slices"

	"github.com/mustra-dev/mustra/internal/store"
)

// The component search inside container images. It answers beside the
// endpoints' components and never among them: updating what is installed on
// an endpoint does nothing for a library in an image it runs.

// imageSearchMaxRows bounds what one search reads, before versions and
// findings narrow it.
const imageSearchMaxRows = 200_000

// sbomImageComponentView is a component or distribution package that images
// contain.
type sbomImageComponentView struct {
	// Ecosystem is empty for a package of a distribution, which Distribution
	// then names ("debian", "rhel").
	Ecosystem    string `json:"ecosystem,omitempty"`
	Distribution string `json:"distribution,omitempty"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	PURL         string `json:"purl,omitempty"`
	// Vulns is how many open vulnerabilities it has.
	Vulns int `json:"vulns"`
	// ImageIDs are the id of each image in Images that contains it.
	ImageIDs []int64 `json:"image_ids"`
}

func (s *Server) searchImageComponents(ctx context.Context, resp *sbomSearchResponse, f store.SBOMSearch, versions versionConstraint, onlyVulnerable bool) error {
	list, err := s.listContainerImages(ctx, "")
	if err != nil {
		return err
	}
	byContent := map[int64][]int{} // -> positions in images
	var images []containerImageRow
	var contents []int64
	for _, im := range list.Images {
		if f.AgentIDs != nil {
			im.Endpoints = slices.DeleteFunc(im.Endpoints, func(e containerImageEndpoint) bool { return !slices.Contains(f.AgentIDs, e.AgentID) })
		}
		if len(im.Endpoints) == 0 {
			continue
		}
		if byContent[im.contentID] == nil {
			contents = append(contents, im.contentID)
		}
		byContent[im.contentID] = append(byContent[im.contentID], len(images))
		images = append(images, im)
	}
	if len(images) == 0 {
		return nil
	}
	limit := f.Limit
	f.Limit = imageSearchMaxRows + 1
	rows, err := s.store.SearchImageComponents(ctx, contents, f)
	if err != nil {
		return err
	}
	if len(rows) > imageSearchMaxRows {
		rows, resp.MoreImageComponents = rows[:imageSearchMaxRows], true
	}
	open, err := s.store.ListOpenImageVulnerabilities(ctx)
	if err != nil {
		return err
	}
	type inContent struct {
		content                  int64
		ecosystem, name, version string
	}
	vulns := map[inContent][]string{}
	for _, v := range open {
		k := inContent{v.ContentID, v.Ecosystem, v.PackageName, v.PackageVersion}
		vulns[k] = append(vulns[k], v.VulnID)
	}
	type identity struct{ ecosystem, osID, name, version string }
	type entry struct {
		view  sbomImageComponentView
		at    []int
		vulns map[string]bool
	}
	found := map[identity]*entry{}
	var order []*entry
	for _, r := range rows {
		if len(versions) > 0 && !versions.matches(r.Version) {
			continue
		}
		id := identity{r.Ecosystem, r.OSID, r.Name, r.Version}
		e := found[id]
		if e == nil {
			e = &entry{view: sbomImageComponentView{Ecosystem: r.Ecosystem, Distribution: r.OSID, Name: r.Name, Version: r.Version, PURL: componentPURL(r.Ecosystem, r.Name, r.Version)}, vulns: map[string]bool{}}
			found[id] = e
			order = append(order, e)
		}
		for _, i := range byContent[r.ContentID] {
			if !slices.Contains(e.at, i) {
				e.at = append(e.at, i)
			}
		}
		for _, v := range vulns[inContent{r.ContentID, r.Ecosystem, r.Name, r.Version}] {
			e.vulns[v] = true
		}
	}
	if onlyVulnerable {
		order = slices.DeleteFunc(order, func(e *entry) bool { return len(e.vulns) == 0 })
	}
	// As the endpoints' are: with findings first, then the most widely used.
	slices.SortStableFunc(order, func(a, b *entry) int {
		if (len(a.vulns) > 0) != (len(b.vulns) > 0) {
			return cmp.Compare(len(b.vulns), len(a.vulns))
		}
		return cmp.Compare(len(b.at), len(a.at))
	})
	if len(order) > limit {
		order, resp.MoreImageComponents = order[:limit], true
	}
	used := map[int]bool{}
	for _, e := range order {
		e.view.Vulns, e.view.ImageIDs = len(e.vulns), make([]int64, 0, len(e.at))
		for _, i := range e.at {
			e.view.ImageIDs = append(e.view.ImageIDs, images[i].ID)
			used[i] = true
		}
		resp.ImageComponents = append(resp.ImageComponents, e.view)
	}
	for i, im := range images {
		if used[i] {
			resp.Images = append(resp.Images, im)
		}
	}
	return nil
}
