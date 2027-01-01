package server

import (
	"cmp"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// What shared content reaches. A package, an end-user message or a rollout
// plan names no endpoints, but what somebody else set up with it runs on
// theirs, unattended and with their rights: changing it there is an act on
// those endpoints. What only people run is checked when they run it.

// packageUse is one way a package reaches endpoints unattended: at the
// version named, or at whatever is the latest when it runs.
type packageUse struct {
	Revision string
	Latest   bool
}

const (
	packageUsers = "schedules, playbooks, rollouts or Self Service already use this package on"
	messageUsers = "schedules, playbooks or rollouts already show this message on"
	planUsers    = "schedules already roll out through this plan to"
)

// packageReach lists the endpoints the package's uses that match reach.
func (s *Server) packageReach(ctx context.Context, packageID string, match func(packageUse) bool) ([]string, error) {
	pkg, err := s.store.GetSoftwarePackage(ctx, packageID)
	if err != nil || pkg == nil {
		return nil, err
	}
	// Nothing pins a package without versions.
	matches := func(revision string, latest bool) bool {
		return match(packageUse{Revision: revision, Latest: latest || revision == "" || pkg.DeployRevision == ""})
	}
	ids, err := s.unattendedReach(ctx,
		func(a store.ScheduledAction) bool {
			return a.PackageID == pkg.ID && matches(a.RevisionID, a.FollowLatest)
		},
		func(st playbookStep) bool { return st.PackageID == pkg.ID && matches(st.RevisionID, st.FollowLatest) },
		// A rollout keeps the version, or the commands, it started with.
		func(p softwareRolloutParams) bool {
			return p.PackageID == pkg.ID && match(packageUse{Revision: cmp.Or(p.RevisionID, "as it started")})
		})
	if err != nil || !matches(pkg.SelfServiceRevision, pkg.SelfServiceFollowLatest) {
		return ids, err
	}
	if pkg.SelfService {
		offered, err := s.groupsReach(ctx, pkg.GroupIDs)
		if err != nil {
			return nil, err
		}
		ids = append(ids, offered...)
	}
	requests, err := s.store.ListCatalogRequests(ctx)
	for _, r := range requests {
		if r.ItemID == pkg.ID && r.Status == "approved" {
			ids = append(ids, r.AgentID)
		}
	}
	return ids, err
}

// unattendedReach is what the schedules, the playbooks that run by themselves
// and the open software rollouts that match reach.
func (s *Server) unattendedReach(ctx context.Context, schedule func(store.ScheduledAction) bool,
	step func(playbookStep) bool, rollout func(softwareRolloutParams) bool) ([]string, error) {
	var ids []string
	add := func(reached []string, err error) error {
		ids = append(ids, reached...)
		return err
	}
	schedules, err := s.store.ListScheduledActions(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range schedules {
		if schedule(a) {
			if err := add(s.scheduleTargetIDs(ctx, a)); err != nil {
				return nil, err
			}
		}
	}
	playbooks, err := s.store.ListPlaybooks(ctx)
	if err != nil {
		return nil, err
	}
	for _, pb := range playbooks {
		var steps []playbookStep
		if err := json.Unmarshal(pb.Steps, &steps); err != nil {
			continue // it does not run either
		}
		if slices.ContainsFunc(steps, step) {
			if err := add(s.playbookReach(ctx, pb.ID)); err != nil {
				return nil, err
			}
		}
	}
	rollouts, err := s.store.OpenSoftwareRollouts(ctx)
	if err != nil {
		return nil, err
	}
	for _, ro := range rollouts {
		if rollout(softwareParams(&ro)) {
			if err := add(s.rolloutReach(ctx, ro)); err != nil {
				return nil, err
			}
		}
	}
	return ids, nil
}

func anyPackageUse(packageUse) bool { return true }

// overPackage is an act on the package that packageID finds for the request,
// reaching what the uses that match reach.
func overPackage(packageID func(*Server, context.Context, *http.Request) (string, error), match func(packageUse) bool) actionResolver {
	return func(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
		return endpointAction{Summary: r.Method + " " + r.URL.Path, StoredAs: packageUsers,
			Stored: func(ctx context.Context) ([]string, error) {
				id, err := packageID(s, ctx, r)
				if err != nil || id == "" {
					return nil, err
				}
				return s.packageReach(ctx, id, match)
			}}, nil
	}
}

func packageInPath(_ *Server, _ context.Context, r *http.Request) (string, error) {
	return r.PathValue("id"), nil
}

// commandPackage is the package with this ID if it has no versions: its files
// go out with the next run. A version names the files it uses, and those
// cannot be deleted.
func (s *Server) commandPackage(ctx context.Context, id string) (string, error) {
	pkg, err := s.store.GetSoftwarePackage(ctx, id)
	if err != nil || pkg == nil || pkg.DeployRevision != "" {
		return "", err
	}
	return pkg.ID, nil
}

func commandPackageInPath(s *Server, ctx context.Context, r *http.Request) (string, error) {
	return s.commandPackage(ctx, r.PathValue("id"))
}

func commandPackageOfFile(s *Server, ctx context.Context, r *http.Request) (string, error) {
	f, err := s.store.GetPackageFile(ctx, r.PathValue("fileID"))
	if err != nil || f == nil {
		return "", err
	}
	return s.commandPackage(ctx, f.PackageID)
}

// remediationPackage is the package an import publishes a new version to.
func remediationPackage(s *Server, ctx context.Context, r *http.Request) (string, error) {
	e, err := findRemediation(r.PathValue("id"))
	if err != nil || e == nil {
		return "", err
	}
	rec, err := s.store.GetRemediationImport(ctx, e.ID)
	if err != nil || rec == nil || rec.Version >= e.Version {
		return "", err
	}
	return rec.PackageID, nil
}

// mayAddPackageFile refuses a file for a package without versions that runs
// where the caller has no rights.
func (s *Server) mayAddPackageFile(w http.ResponseWriter, r *http.Request) bool {
	scope, err := s.endpointScope(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	if scope == nil {
		return true
	}
	a, err := overPackage(commandPackageInPath, anyPackageUse)(s, r, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	return s.authorizeStored(w, r, a, scope)
}

// resolvePackageSave: a saved package changes what already uses it, and one
// offered in Self Service can be installed by whoever it is offered to.
func resolvePackageSave(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var b struct {
		ID          string   `json:"id"`
		Kind        string   `json:"kind"`
		SelfService bool     `json:"self_service"`
		GroupIDs    []string `json:"group_ids"`
	}
	_ = json.Unmarshal(body, &b) // the handler says what is wrong with it
	id := cmp.Or(r.PathValue("id"), b.ID)
	return endpointAction{Summary: "save package " + id, StoredAs: packageUsers,
		Stored: func(ctx context.Context) ([]string, error) { return s.packageReach(ctx, id, anyPackageUse) },
		Fleet: func(ctx context.Context) ([]string, error) {
			if !b.SelfService || b.Kind == store.KindAction {
				return nil, nil
			}
			return s.groupsReach(ctx, b.GroupIDs)
		}}, nil
}

func resolvePublish(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var b publishDeployRequest
	_ = json.Unmarshal(body, &b)
	return overPackage(packageOfRevision, func(u packageUse) bool { return u.Latest || b.RetirePrevious })(s, r, body)
}

// resolveRetire: what runs the version stops, and what follows the latest
// one goes back to the version before it.
func resolveRetire(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var b retireDeployRequest
	_ = json.Unmarshal(body, &b)
	id := r.PathValue("revision")
	rev, err := s.store.GetDeployRevision(r.Context(), id)
	if err != nil || rev == nil {
		return endpointAction{}, err
	}
	pkg, err := s.store.GetSoftwarePackage(r.Context(), rev.PackageID)
	if err != nil {
		return endpointAction{}, err
	}
	current := pkg != nil && pkg.DeployRevision == id
	return overPackage(packageOfRevision, func(u packageUse) bool {
		if b.EntirePackage {
			return true
		}
		if u.Latest {
			return current
		}
		return u.Revision == id
	})(s, r, body)
}

func packageOfRevision(s *Server, ctx context.Context, r *http.Request) (string, error) {
	rev, err := s.store.GetDeployRevision(ctx, r.PathValue("revision"))
	if err != nil || rev == nil {
		return "", err
	}
	return rev.PackageID, nil
}

// overShared is over for content that reaches endpoints through what uses
// it, and says so when it refuses.
func overShared(param, usedAs string, reach storedReach) actionResolver {
	inner := over(param, reach)
	return func(s *Server, r *http.Request, body []byte) (endpointAction, error) {
		a, err := inner(s, r, body)
		a.StoredAs = usedAs
		return a, err
	}
}

// messageReach is where an end-user message is shown unattended.
func (s *Server) messageReach(ctx context.Context, id string) ([]string, error) {
	return s.unattendedReach(ctx,
		func(a store.ScheduledAction) bool { return a.NotifyMessageID == id },
		func(st playbookStep) bool { return st.MessageID == id },
		func(p softwareRolloutParams) bool { return p.NotifyMessageID == id })
}

// planReach is what the schedules that roll out through a plan reach. A
// rollout under way keeps the rings it started with.
func (s *Server) planReach(ctx context.Context, id string) ([]string, error) {
	never := func(softwareRolloutParams) bool { return false }
	ids, err := s.unattendedReach(ctx, func(a store.ScheduledAction) bool { return a.PlanID == id },
		func(playbookStep) bool { return false }, never)
	if err != nil {
		return nil, err
	}
	schedules, err := s.store.ListPatchSchedules(ctx)
	if err != nil {
		return nil, err
	}
	for _, sc := range schedules {
		if sc.PlanID != id {
			continue
		}
		agents, err := s.resolvePatchTargetsWith(ctx, sc.TargetOS, sc.TargetSite, sc.TargetAgent, sc.TargetVulnID, true)
		if err != nil {
			return nil, err
		}
		ids = append(ids, agentIDsOf(filterToAgents(agents, sc.TargetAgents))...)
	}
	return ids, nil
}

func (s *Server) surveyReachSent(ctx context.Context, id string) ([]string, error) {
	return s.store.SurveySentTo(ctx, id)
}

// credConnectionReach is the endpoints that are sent what a connection's
// provider issues.
func (s *Server) credConnectionReach(ctx context.Context, id string) ([]string, error) {
	creds, err := s.store.ListAppCredentials(ctx)
	var ids []string
	for _, c := range creds {
		if c.ConnectionID == id && c.Mode == "push" && c.PushAgentID != "" {
			ids = append(ids, c.PushAgentID)
		}
	}
	return ids, err
}

// attributeReach is the endpoints with a value for the attribute. Deleting
// it takes them out of the groups that ask for one, some of which decide
// access.
func (s *Server) attributeReach(ctx context.Context, id string) ([]string, error) {
	attr, err := s.store.GetAssetAttribute(ctx, id)
	if err != nil || attr == nil {
		return nil, err
	}
	values, err := s.store.AttributeValuesByAgent(ctx)
	var ids []string
	for agent, v := range values {
		if _, ok := v[attr.Name]; ok {
			ids = append(ids, agent)
		}
	}
	return ids, err
}

// resolvePush names the endpoint a push would install the agent on again, as
// root, when its target is one. A host that is no endpoint yet is nobody's.
func resolvePush(s *Server, _ *http.Request, body []byte) (endpointAction, error) {
	var b pushRequest
	_ = json.Unmarshal(body, &b)
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b.Target), "."))
	return endpointAction{Summary: "push the agent to " + target, Fleet: func(ctx context.Context) ([]string, error) {
		agents, err := s.store.ListAgents(ctx, s.staleAfter())
		if err != nil || target == "" {
			return nil, err
		}
		return endpointsAt(agents, target, pushAddresses(ctx, target)), nil
	}}, nil
}

// pushAddresses is the addresses a push to target could connect to.
func pushAddresses(ctx context.Context, target string) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	if ip, err := netip.ParseAddr(target); err == nil {
		out[ip.Unmap().WithZone("")] = true
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// A name that does not resolve cannot be pushed to either.
	found, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", target)
	for _, ip := range found {
		out[ip.Unmap().WithZone("")] = true
	}
	return out
}

// endpointsAt is the endpoints in the fleet that go by the name or have one
// of the addresses. A retired endpoint's address may be another machine's by
// now.
func endpointsAt(agents []store.AgentRecord, name string, addrs map[netip.Addr]bool) []string {
	short, _, _ := strings.Cut(name, ".")
	_, err := netip.ParseAddr(name)
	isName := err != nil
	var ids []string
	for _, a := range agents {
		if !a.Managed {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(a.Hostname, "."))
		at := isName && host != "" && (host == name || host == short)
		for _, raw := range a.IPs {
			// A loopback address is every endpoint's own.
			ip, err := netip.ParseAddr(raw)
			at = at || err == nil && !ip.IsLoopback() && addrs[ip.Unmap().WithZone("")]
		}
		if at {
			ids = append(ids, a.AgentID)
		}
	}
	return ids
}
