package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Which application to update for a vulnerable component.
//
// "Update log4j-core to 2.17.1" is not something an operator can do when the
// jar ships inside a vendor's product: the product has to be updated. No
// source says which release of a product carries which library, so this names
// the application, its version and whether a newer one is on offer, and
// leaves it to the next scan to say whether that was enough.

// remediationApplication is one application, or folder, that carries it.
type remediationApplication struct {
	Name string `json:"name"`
	// Installed is true when Name is software the endpoints list as
	// installed; otherwise it is the folder or file the component is in.
	Installed bool `json:"installed"`
	// Versions are the installed versions of the application.
	Versions []string `json:"versions"`
	// ComponentVersions are the vulnerable versions found in it.
	ComponentVersions []string `json:"component_versions"`
	// Path is one place it was found.
	Path      string   `json:"path"`
	Endpoints []string `json:"endpoints"`
	AgentIDs  []string `json:"agent_ids"`
	// UpdateVersion is a newer version of the application that an
	// endpoint's pending updates offer now.
	UpdateVersion string `json:"update_version,omitempty"`
	// CatalogPackages are packages of that name in the software catalog.
	CatalogPackages []string `json:"catalog_packages"`
}

// remediationApplicationsResponse is what GET
// /api/risk/remediation/applications answers.
type remediationApplicationsResponse struct {
	Package       string                   `json:"package"`
	FixedVersions []string                 `json:"fixed_versions"`
	Applications  []remediationApplication `json:"applications"`
	// More is set when there were more places than were read.
	More bool `json:"more"`
}

const remediationPlacesLimit = 20000

// GET /api/risk/remediation/applications?package=
func (s *Server) handleRemediationApplications(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := strings.TrimSpace(r.URL.Query().Get("package"))
	if name == "" {
		http.Error(w, "package is required", http.StatusBadRequest)
		return
	}
	places, err := s.store.VulnerableComponentPlaces(ctx, name, remediationPlacesLimit+1)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp := remediationApplicationsResponse{Package: name, FixedVersions: []string{}, Applications: []remediationApplication{}}
	if len(places) > remediationPlacesLimit {
		places, resp.More = places[:remediationPlacesLimit], true
	}
	if len(places) == 0 {
		writeJSONResponse(w, resp)
		return
	}
	var ids []string
	for _, p := range places {
		if len(p.FixedVersions) > 0 {
			if fix := slices.MaxFunc(p.FixedVersions, compareComponentVersions); !slices.Contains(resp.FixedVersions, fix) {
				resp.FixedVersions = append(resp.FixedVersions, fix)
			}
		}
		if len(ids) == 0 || ids[len(ids)-1] != p.AgentID { // ordered by endpoint
			ids = append(ids, p.AgentID)
		}
	}
	installed := map[string][]proto.InstalledApp{}
	pending := map[string]map[string]string{}
	rows, err := s.store.ListSensorDataForAgents(ctx, ids, []string{string(proto.SensorInstalledApps), string(proto.SensorPatches)})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, row := range rows {
		if row.Sensor == string(proto.SensorInstalledApps) {
			var apps []proto.InstalledApp
			_ = json.Unmarshal(row.Data, &apps)
			installed[row.AgentID] = apps
			continue
		}
		var patches []proto.PatchInfo
		_ = json.Unmarshal(row.Data, &patches)
		m := map[string]string{}
		for _, p := range patches {
			m[appKey(p.Name)] = p.NewVersion
		}
		pending[row.AgentID] = m
	}
	catalog := map[string][]string{}
	if pkgs, err := s.store.ListSoftwarePackages(ctx); err == nil {
		for _, p := range pkgs {
			catalog[appKey(p.Name)] = append(catalog[appKey(p.Name)], p.Name)
		}
	}

	byName := map[string]*remediationApplication{}
	add := func(list *[]string, v string) {
		if v != "" && !slices.Contains(*list, v) {
			*list = append(*list, v)
		}
	}
	for _, p := range places {
		app, found := carrierApplication(p.OS, p.Path, p.Owner, installed[p.AgentID])
		key := appKey(app.Name)
		if !found {
			key = "\x00" + app.Name // a folder that only shares the name
		}
		a := byName[key]
		if a == nil {
			a = &remediationApplication{Name: app.Name, Installed: found, Path: p.Path, Versions: []string{}, ComponentVersions: []string{}, CatalogPackages: []string{}}
			if found {
				a.CatalogPackages = nonNil(catalog[key])
			}
			byName[key] = a
		}
		add(&a.Versions, app.Version)
		add(&a.ComponentVersions, p.Version)
		if len(a.AgentIDs) == 0 || a.AgentIDs[len(a.AgentIDs)-1] != p.AgentID {
			a.AgentIDs = append(a.AgentIDs, p.AgentID)
			a.Endpoints = append(a.Endpoints, p.Hostname)
		}
		if found && a.UpdateVersion == "" {
			a.UpdateVersion = pending[p.AgentID][key]
		}
	}
	for _, a := range byName {
		sort.Strings(a.Versions)
		sort.Strings(a.ComponentVersions)
		sortEndpointPairs(a.Endpoints, a.AgentIDs)
		resp.Applications = append(resp.Applications, *a)
	}
	slices.SortFunc(resp.FixedVersions, compareComponentVersions)
	sort.Slice(resp.Applications, func(i, j int) bool {
		a, b := resp.Applications[i], resp.Applications[j]
		if a.Installed != b.Installed {
			return a.Installed
		}
		if len(a.Endpoints) != len(b.Endpoints) {
			return len(a.Endpoints) > len(b.Endpoints)
		}
		return a.Name < b.Name
	})
	writeJSONResponse(w, resp)
}

// carrierApplication names the application a component's file belongs to. It
// matches installed software only by whole name, against the folders the file
// is in: a near match would send somebody to update the wrong product.
// Without one it answers the folder, and false.
func carrierApplication(os, path, owner string, installed []proto.InstalledApp) (proto.InstalledApp, bool) {
	outer, _, _ := strings.Cut(path, "!/") // a jar inside a jar is in the outer one
	sep := "/"
	if os == "windows" {
		sep = `\`
		outer, owner = strings.ReplaceAll(outer, "/", sep), strings.ReplaceAll(owner, "/", sep)
	}
	segs := strings.Split(outer, sep)
	var names []string // candidate product folders, most specific first
	fallback := owner
	switch os {
	case "darwin":
		for i, seg := range segs {
			if app, ok := strings.CutSuffix(seg, ".app"); ok {
				names, fallback = []string{app}, strings.Join(segs[:i+1], sep)
				break
			}
		}
	case "windows":
		if i := windowsProductFolder(segs); i > 0 && i < len(segs)-1 {
			end := min(i+2, len(segs)-1) // the last part is the file
			for j := end - 1; j >= i; j-- {
				names = append(names, segs[j])
			}
			fallback = strings.Join(segs[:end], sep)
		}
	default:
		if len(segs) > 3 && segs[1] == "opt" {
			end := min(4, len(segs)-1)
			for j := end - 1; j >= 2; j-- {
				names = append(names, segs[j])
			}
			fallback = strings.Join(segs[:end], sep)
		}
	}
	for _, n := range names {
		for _, a := range installed {
			if appKey(a.Name) == appKey(n) {
				return a, true
			}
		}
	}
	if fallback == "" {
		fallback = outer
	}
	return proto.InstalledApp{Name: fallback}, false
}

// windowsProductFolder is where in a path the vendor or product folder is, or
// 0 when it is not in a place programs are installed.
func windowsProductFolder(segs []string) int {
	for i, seg := range segs {
		switch strings.ToLower(seg) {
		case "program files", "program files (x86)", "programdata":
			return i + 1
		case "local", "roaming":
			if i > 0 && strings.EqualFold(segs[i-1], "appdata") {
				if i+1 < len(segs) && strings.EqualFold(segs[i+1], "programs") {
					return i + 2
				}
				return i + 1
			}
		}
	}
	return 0
}

var (
	appNameNote    = regexp.MustCompile(`\s*\([^)]*\)`)
	appNameVersion = regexp.MustCompile(`[\s_-]+v?\d+(\.\d+)+\S*$`)
)

// appKey is a product name without what installers add to it: "7-Zip 24.08
// (x64)" and "7-Zip" are one product.
func appKey(name string) string {
	name = appNameNote.ReplaceAllString(name, "")
	name = appNameVersion.ReplaceAllString(strings.TrimSpace(name), "")
	return strings.ToLower(strings.TrimSpace(name))
}
