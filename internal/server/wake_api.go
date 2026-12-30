package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
	"github.com/mustra-dev/mustra/internal/wol"
)

// Wake-on-LAN through relays (wake.go plans, this file carries it out).
//
// A request names endpoints or a group. Each target that is offline gets
// up to relays_per_target online endpoints on its own subnet, which send
// the magic packet over the bus's request/reply command ("wake_on_lan").
// The run is recorded per target and settled by wakeWatchLoop: "woke"
// when the endpoint checks in after the packets went out, "not_woken" at
// the deadline. Targets that cannot be woken say why.

const wakeServerFallbackKey = "wake.server_fallback"

// wakeRequest is the body of POST /api/wake and POST /api/wake/preview.
type wakeRequest struct {
	// AgentIDs are the endpoints to wake. Either these or GroupID.
	AgentIDs []string `json:"agent_ids"`
	// GroupID wakes the members of a computer group. A group that no
	// longer exists wakes nothing.
	GroupID string `json:"group_id"`
	// RelaysPerTarget is how many online endpoints send for each target
	// (1-5, default 2). More than one survives a relay that is on the
	// subnet but cannot broadcast (a firewall, a VPN client).
	RelaysPerTarget int `json:"relays_per_target"`
	// WaitMinutes is how long a target has to check in before it counts
	// as not woken (1-60, default 10).
	WaitMinutes int `json:"wait_minutes"`
	// SecureOn is an optional six-byte SecureOn password, as
	// aa:bb:cc:dd:ee:ff, for network cards configured to require one.
	// Left out, an endpoint's remembered password is used, if it has one.
	SecureOn string `json:"secure_on"`
	// RememberSecureOn keeps the password, sealed, for these endpoints'
	// later wakes, scheduled ones included. It needs the credential
	// encryption key to be set. Ignored by a preview.
	RememberSecureOn bool `json:"remember_secure_on"`
}

// wakePlanRelay is a relay in a preview.
type wakePlanRelay struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	// SeenMAC is true when this relay has the target's MAC in its own
	// neighbour table; SameSite when it is at the target's site.
	SeenMAC  bool `json:"seen_mac"`
	SameSite bool `json:"same_site"`
	// Gateway compares the routers the two go through, by MAC address:
	// "same", "different" (another place that uses the same addresses, or a
	// router replaced since), or left out when it cannot be told.
	Gateway string `json:"gateway,omitempty"`
}

// wakePreviewTarget is one target in POST /api/wake/preview.
type wakePreviewTarget struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	// Status is ready, already_online or no_relay.
	Status  string   `json:"status"`
	Reason  string   `json:"reason,omitempty"`
	MACs    []string `json:"macs"`
	Subnets []string `json:"subnets"`
	// Relays are the relays that would be asked, best first.
	Relays []wakePlanRelay `json:"relays"`
	// ServerFallback is true when no relay is available but the server
	// would send a directed broadcast itself (Wake-on-LAN settings).
	ServerFallback bool `json:"server_fallback,omitempty"`
	// WakeReady is whether the endpoint's network card is set to wake it on
	// a magic packet, as its agent last reported: yes, no or unknown. "no"
	// is a warning; the endpoint is woken all the same.
	WakeReady string `json:"wake_ready"`
	// SecureOnSaved is true when the endpoint's SecureOn password is
	// remembered.
	SecureOnSaved bool `json:"secure_on_saved"`
}

// wakePreviewResponse is what POST /api/wake/preview answers.
type wakePreviewResponse struct {
	Targets        []wakePreviewTarget `json:"targets"`
	ServerFallback bool                `json:"server_fallback"`
	// CanRemember is false when there is no credential encryption key to
	// seal a SecureOn password with.
	CanRemember bool `json:"can_remember"`
}

// wakeRunResponse is a run with its targets: what POST /api/wake and
// GET /api/wake/runs/{id} answer.
type wakeRunResponse struct {
	Run     store.WakeRun      `json:"run"`
	Targets []store.WakeTarget `json:"targets"`
}

// wakeRunsResponse is what GET /api/wake/runs answers.
type wakeRunsResponse struct {
	Runs []store.WakeRun `json:"runs"`
}

// wakeSettings is GET/PUT /api/wake/settings.
type wakeSettings struct {
	// ServerFallback lets the server send a directed broadcast itself for
	// a target no relay can reach. It works only where the server is on
	// the target's subnet or routers forward directed broadcasts to it,
	// which most do not by default.
	ServerFallback bool `json:"server_fallback"`
}

// resolveWake is the gate's view of a wake: the named endpoints, else the
// group's members (narrowed to what the requester manages). Never the
// whole fleet: a wake with no targets is refused.
func resolveWake(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	ids := bodyStrings(body, "agent_ids")
	groups := bodyStrings(body, "group_id")
	if len(ids) == 0 && len(groups) == 0 {
		return endpointAction{}, httpError{http.StatusBadRequest, "name the endpoints to wake (agent_ids) or a group (group_id)"}
	}
	a := endpointAction{Explicit: ids, NarrowFleet: true, Summary: "Wake-on-LAN"}
	if len(ids) == 0 {
		a.Fleet = func(ctx context.Context) ([]string, error) { return s.groupMembers(ctx, groups) }
	}
	return a, nil
}

func (r *wakeRequest) normalise() error {
	if r.RelaysPerTarget == 0 {
		r.RelaysPerTarget = wakeDefaultRelays
	}
	if r.RelaysPerTarget < 1 || r.RelaysPerTarget > wakeMaxRelays {
		return fmt.Errorf("relays_per_target is 1 to %d", wakeMaxRelays)
	}
	if r.WaitMinutes == 0 {
		r.WaitMinutes = int(wakeDefaultWait / time.Minute)
	}
	if r.WaitMinutes < 1 || time.Duration(r.WaitMinutes)*time.Minute > wakeMaxWait {
		return fmt.Errorf("wait_minutes is 1 to %d", int(wakeMaxWait/time.Minute))
	}
	if _, err := wol.ParseSecureOn(r.SecureOn); err != nil {
		return err
	}
	r.SecureOn = strings.TrimSpace(r.SecureOn)
	return nil
}

// wakeTargetIDs is the request's endpoints: as named, or the group's.
func (s *Server) wakeTargetIDs(ctx context.Context, req wakeRequest) ([]string, error) {
	ids := req.AgentIDs
	if len(ids) == 0 && req.GroupID != "" {
		var err error
		if ids, err = s.groupMembers(ctx, []string{req.GroupID}); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	out := ids[:0:0]
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// loadWakeFleet reads every endpoint with its networks, and every
// endpoint's neighbour table, for planWake.
func (s *Server) loadWakeFleet(ctx context.Context) (map[string]wakeEndpoint, []wakeEndpoint, map[string]map[string]bool, error) {
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, nil, nil, err
	}
	nets, err := s.store.ListSensorDataForSensor(ctx, string(proto.SensorNetwork))
	if err != nil {
		return nil, nil, nil, err
	}
	nicsByAgent := map[string][]wakeNIC{}
	for _, row := range nets {
		var ifaces []proto.NetworkInterfaceInfo
		if json.Unmarshal(row.Data, &ifaces) != nil {
			continue
		}
		nicsByAgent[row.AgentID] = wakeNICsFromSnapshot(ifaces)
	}
	byID := make(map[string]wakeEndpoint, len(agents))
	fleet := make([]wakeEndpoint, 0, len(agents))
	for _, a := range agents {
		nics, has := nicsByAgent[a.AgentID]
		ep := wakeEndpoint{AgentID: a.AgentID, Hostname: a.Hostname, Site: a.Site, Online: a.Online,
			Managed: a.Managed, HasInventory: has, NICs: nics}
		if a.LastHeartbeat != nil {
			ep.LastHeartbeat = *a.LastHeartbeat
		}
		byID[a.AgentID] = ep
		fleet = append(fleet, ep)
	}
	neighbors := map[string]map[string]bool{}
	if rows, err := s.store.ListSensorDataForSensor(ctx, string(proto.SensorNeighbors)); err == nil {
		for _, row := range rows {
			var list []proto.NeighborInfo
			if json.Unmarshal(row.Data, &list) != nil {
				continue
			}
			set := map[string]bool{}
			for _, n := range list {
				if m, err := wol.ParseMAC(n.MAC); err == nil {
					set[m.String()] = true
				}
			}
			neighbors[row.AgentID] = set
		}
	}
	return byID, fleet, neighbors, nil
}

// planWakeFor plans a wake of ids as the user in ctx. Unknown ids are
// planned as no_relay with that reason.
func (s *Server) planWakeFor(ctx context.Context, ids []string) ([]wakePlanTarget, error) {
	byID, fleet, neighbors, err := s.loadWakeFleet(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.endpointScope(ctx)
	if err != nil {
		return nil, err
	}
	var targets []wakeEndpoint
	var unknown []wakePlanTarget
	for _, id := range ids {
		ep, ok := byID[id]
		if !ok {
			unknown = append(unknown, wakePlanTarget{AgentID: id, Status: store.WakeNoRelay, Reason: "no endpoint with this id is in inventory"})
			continue
		}
		targets = append(targets, ep)
	}
	return append(planWake(targets, fleet, scope, neighbors), unknown...), nil
}

func (s *Server) wakeServerFallback(ctx context.Context) bool {
	v, err := s.store.GetSetting(ctx, wakeServerFallbackKey)
	return err == nil && v == "true"
}

func (s *Server) readWakeRequest(w http.ResponseWriter, r *http.Request) (wakeRequest, []string, bool) {
	var req wakeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return req, nil, false
	}
	if err := req.normalise(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return req, nil, false
	}
	ids, err := s.wakeTargetIDs(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return req, nil, false
	}
	if len(ids) == 0 {
		http.Error(w, "there are no endpoints to wake: the group is empty or no longer exists", http.StatusBadRequest)
		return req, nil, false
	}
	if len(ids) > wakeMaxTargets {
		http.Error(w, fmt.Sprintf("a wake takes at most %d endpoints", wakeMaxTargets), http.StatusBadRequest)
		return req, nil, false
	}
	return req, ids, true
}

// handleWakePreview answers POST /api/wake/preview: what a wake of these
// endpoints would do, and why any of them cannot be woken, without
// sending anything.
func (s *Server) handleWakePreview(w http.ResponseWriter, r *http.Request) {
	req, ids, ok := s.readWakeRequest(w, r)
	if !ok {
		return
	}
	plan, err := s.planWakeFor(r.Context(), ids)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	saved, err := s.store.WakePasswords(r.Context(), ids)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fallback := s.wakeServerFallback(r.Context())
	out := wakePreviewResponse{Targets: make([]wakePreviewTarget, 0, len(plan)), ServerFallback: fallback, CanRemember: s.vault != nil}
	for _, p := range plan {
		t := wakePreviewTarget{AgentID: p.AgentID, Hostname: p.Hostname, Status: p.Status, Reason: p.Reason,
			MACs: nonNilStringSlice(p.MACs), Subnets: nonNilStringSlice(p.Subnets), Relays: []wakePlanRelay{},
			WakeReady: firstNonEmptyString(p.WakeReady, proto.WakeArmedUnknown)}
		t.SecureOnSaved = saved[p.AgentID] != ""
		for i, c := range p.Candidates {
			if i == req.RelaysPerTarget {
				break
			}
			t.Relays = append(t.Relays, wakePlanRelay{AgentID: c.AgentID, Hostname: c.Hostname, SeenMAC: c.SeenMAC, SameSite: c.SameSite, Gateway: c.Gateway})
		}
		t.ServerFallback = fallback && p.Status == store.WakeNoRelay && len(p.Wakeable) > 0
		out.Targets = append(out.Targets, t)
	}
	writeJSONResponse(w, out)
}

// handleWake answers POST /api/wake: wake the endpoints now.
func (s *Server) handleWake(w http.ResponseWriter, r *http.Request) {
	req, ids, ok := s.readWakeRequest(w, r)
	if !ok {
		return
	}
	if req.RememberSecureOn {
		if req.SecureOn == "" {
			http.Error(w, "enter the SecureOn password to remember", http.StatusBadRequest)
			return
		}
		if s.vault == nil {
			http.Error(w, "a password can only be remembered with a credential encryption key (MUSTRA_CREDENTIAL_ENCRYPTION_KEY)", http.StatusBadRequest)
			return
		}
		if err := s.rememberWakePassword(r.Context(), ids, req.SecureOn); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	who := auth.CurrentUser(r.Context()).Username
	source := "console"
	if _, isToken := auth.Token(r.Context()); isToken {
		source = "api"
	}
	// Relays are asked in turn, which takes a while; closing the page must
	// not stop the rest or lose the record of what was sent.
	run, targets, err := s.wake(context.WithoutCancel(r.Context()), who, source, ids, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, wakeRunResponse{Run: run, Targets: targets})
}

// wake plans, audits, sends and records one wake run.
func (s *Server) wake(ctx context.Context, who, source string, ids []string, req wakeRequest) (store.WakeRun, []store.WakeTarget, error) {
	plan, err := s.planWakeFor(ctx, ids)
	if err != nil {
		return store.WakeRun{}, nil, err
	}
	run := store.WakeRun{ID: idgen.New("wake-"), RequestedBy: who, Source: source,
		RelaysPerTarget: req.RelaysPerTarget, WaitSeconds: req.WaitMinutes * 60, CreatedAt: time.Now().UTC()}
	ready := 0
	for _, p := range plan {
		if p.Status == "ready" {
			ready++
		}
	}
	run.Summary = fmt.Sprintf("Wake %d endpoint(s)", len(plan))
	if len(plan) == 1 {
		run.Summary = "Wake " + firstNonEmptyString(plan[0].Hostname, plan[0].AgentID)
	}
	// Recorded before anything is sent, like every endpoint action: what
	// was asked for is worth keeping even if no relay answers.
	s.audit(ctx, auditEvent{Action: "endpoint.wake", Actor: who, Target: run.Summary,
		Detail: map[string]any{"run_id": run.ID, "targets": len(plan), "with_relays": ready,
			"relays_per_target": req.RelaysPerTarget, "wait_minutes": req.WaitMinutes,
			"secure_on": req.SecureOn != "", "secure_on_remembered": req.RememberSecureOn, "source": source, "agent_ids": ids}})

	targets := s.dispatchWake(ctx, plan, req)
	now := time.Now().UTC()
	deadline := now.Add(time.Duration(req.WaitMinutes) * time.Minute)
	for i := range targets {
		if targets[i].Status == store.WakeSent {
			targets[i].SentAt, targets[i].Deadline = &now, &deadline
		}
	}
	if err := s.store.CreateWakeRun(ctx, run, targets); err != nil {
		return run, nil, err
	}
	saved, savedTargets, err := s.store.GetWakeRun(ctx, run.ID)
	if err != nil || saved == nil {
		return run, targets, err
	}
	return *saved, savedTargets, nil
}

// wakeAssignment is one target's share of a relay's command.
type wakeAssignment struct {
	target int // index into the plan
	relay  wakeCandidate
}

// dispatchWake sends the plan: each ready target's best relays first, then
// the next ones for targets none of those reached, then (if allowed) the
// server itself. It returns a record per target.
func (s *Server) dispatchWake(ctx context.Context, plan []wakePlanTarget, req wakeRequest) []store.WakeTarget {
	out := make([]store.WakeTarget, len(plan))
	next := make([]int, len(plan)) // next candidate per target
	sentOK := make([]int, len(plan))
	for i, p := range plan {
		out[i] = store.WakeTarget{AgentID: p.AgentID, Hostname: p.Hostname, Status: p.Status, Reason: p.Reason,
			MACs: p.MACs, Subnets: p.Subnets, Relays: []store.WakeRelayUse{},
			WakeReady: firstNonEmptyString(p.WakeReady, proto.WakeArmedUnknown)}
	}
	secure := s.wakePasswords(ctx, plan, req.SecureOn)
	// Two rounds: the first asks relays_per_target relays per target; the
	// second asks as many again for targets with no successful send,
	// covering relays too old to know the command or briefly unreachable.
	for round := 0; round < 2; round++ {
		var batch []wakeAssignment
		for i, p := range plan {
			if p.Status != "ready" || (round > 0 && sentOK[i] > 0) {
				continue
			}
			for n := 0; n < req.RelaysPerTarget && next[i] < len(p.Candidates); n++ {
				batch = append(batch, wakeAssignment{target: i, relay: p.Candidates[next[i]]})
				next[i]++
			}
		}
		if len(batch) == 0 {
			break
		}
		for _, r := range s.sendWakeBatch(ctx, batch, secure) {
			out[r.target].Relays = append(out[r.target].Relays, r.use)
			if r.use.Sent > 0 {
				sentOK[r.target]++
			}
		}
	}
	fallback := s.wakeServerFallback(ctx)
	for i, p := range plan {
		switch {
		case p.Status != "ready" && !(p.Status == store.WakeNoRelay && fallback && len(p.Wakeable) > 0):
			continue
		case sentOK[i] > 0:
			out[i].Status, out[i].Reason = store.WakeSent, ""
			continue
		}
		if fallback && len(p.Wakeable) > 0 {
			use := s.serverWake(p.Wakeable, secure[i])
			out[i].Relays = append(out[i].Relays, use...)
			for _, u := range use {
				if u.Sent > 0 {
					sentOK[i]++
				}
			}
			if sentOK[i] > 0 {
				out[i].Status, out[i].Reason = store.WakeSent, "sent by the server (no relay was available or none could send)"
				continue
			}
		}
		if p.Status == "ready" {
			out[i].Status = store.WakeFailed
			var errs []string
			for _, u := range out[i].Relays {
				if u.Error != "" {
					errs = append(errs, firstNonEmptyString(u.Hostname, u.AgentID)+": "+u.Error)
				}
			}
			out[i].Reason = "no relay could send the magic packet: " + strings.Join(errs, "; ")
		}
	}
	return out
}

type wakeSendResult struct {
	target int
	use    store.WakeRelayUse
}

// sendWakeBatch groups assignments by relay into wake_on_lan commands and
// sends them in parallel, a few at a time.
func (s *Server) sendWakeBatch(ctx context.Context, batch []wakeAssignment, secure []string) []wakeSendResult {
	type relayJob struct {
		relay wakeCandidate
		items []wakeAssignment
	}
	jobs := map[string]*relayJob{}
	var order []string
	for _, a := range batch {
		j := jobs[a.relay.AgentID]
		if j == nil {
			j = &relayJob{relay: a.relay}
			jobs[a.relay.AgentID] = j
			order = append(order, a.relay.AgentID)
		}
		j.items = append(j.items, a)
	}
	var mu sync.Mutex
	var results []wakeSendResult
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, id := range order {
		j := jobs[id]
		// One command per WakeMaxTargets wake targets.
		var cmdTargets []proto.WakeTarget
		var owners []int // plan index per command target
		flush := func() {
			if len(cmdTargets) == 0 {
				return
			}
			ts, os := cmdTargets, owners
			cmdTargets, owners = nil, nil
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				res := s.sendWakeCommand(ctx, j.relay.AgentID, ts)
				mu.Lock()
				defer mu.Unlock()
				// Fold per-(MAC, subnet) results into one entry per target.
				per := map[int]*store.WakeRelayUse{}
				var idx []int
				for k, owner := range os {
					u := per[owner]
					if u == nil {
						u = &store.WakeRelayUse{AgentID: j.relay.AgentID, Hostname: j.relay.Hostname, Subnet: ts[k].Subnet}
						per[owner] = u
						idx = append(idx, owner)
					}
					u.Sent += res[k].Sent
					if res[k].Error != "" && u.Error == "" {
						u.Error = res[k].Error
					}
				}
				for _, owner := range idx {
					results = append(results, wakeSendResult{target: owner, use: *per[owner]})
				}
			}()
		}
		for _, it := range j.items {
			for _, t := range it.relay.Targets {
				t.SecureOn = secure[it.target]
				cmdTargets = append(cmdTargets, t)
				owners = append(owners, it.target)
				if len(cmdTargets) == proto.WakeMaxTargets {
					flush()
				}
			}
		}
		flush()
	}
	wg.Wait()
	sort.SliceStable(results, func(a, b int) bool { return results[a].target < results[b].target })
	return results
}

// sendWakeCommand sends one wake_on_lan command and returns one result
// per target, in order, with the failure copied to each when the relay
// did not answer.
func (s *Server) sendWakeCommand(ctx context.Context, relayID string, targets []proto.WakeTarget) []proto.WakeTargetResult {
	fail := func(msg string) []proto.WakeTargetResult {
		out := make([]proto.WakeTargetResult, len(targets))
		for i, t := range targets {
			out[i] = proto.WakeTargetResult{MAC: t.MAC, Subnet: t.Subnet, Error: msg}
		}
		return out
	}
	payload, err := json.Marshal(proto.AgentCommand{Cmd: "wake_on_lan", Wake: &proto.WakeJob{Targets: targets}})
	if err != nil {
		return fail(err.Error())
	}
	if s.nc == nil {
		return fail("the server is not connected to the message bus")
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	msg, err := s.nc.RequestWithContext(rctx, bnats.Cmd(relayID), payload)
	if err != nil {
		return fail("the relay did not answer: " + err.Error())
	}
	var res proto.AgentCommandResult
	if err := json.Unmarshal(msg.Data, &res); err != nil {
		return fail("malformed answer from the relay")
	}
	if !res.OK || res.Wake == nil {
		e := firstNonEmptyString(res.Error, "the relay sent nothing")
		if strings.HasPrefix(e, "unknown command") {
			e = "the relay's agent is too old to relay Wake-on-LAN; update it"
		}
		return fail(e)
	}
	if len(res.Wake.Targets) != len(targets) {
		return fail("the relay answered for a different number of targets")
	}
	return res.Wake.Targets
}

// serverWake is the optional fallback: the server sends to each target
// subnet's broadcast address itself, and also on the limited broadcast
// when it has an address on that subnet.
func (s *Server) serverWake(targets []proto.WakeTarget, secureOn string) []store.WakeRelayUse {
	secure, _ := wol.ParseSecureOn(secureOn)
	local := serverIPv4Nets()
	var out []store.WakeRelayUse
	for _, t := range targets {
		use := store.WakeRelayUse{AgentID: "server", Hostname: "mustra server", Subnet: t.Subnet}
		mac, err := wol.ParseMAC(t.MAC)
		pfx, perr := netip.ParsePrefix(t.Subnet)
		if err != nil || perr != nil {
			use.Error = "invalid target"
			out = append(out, use)
			continue
		}
		packet, _ := wol.MagicPacket(mac, secure)
		var dsts []netip.Addr
		var from netip.Addr
		if b, ok := wol.DirectedBroadcast(pfx); ok {
			dsts = append(dsts, b)
		}
		if a, ok := local[pfx.Masked()]; ok {
			from = a
			dsts = append(dsts, wol.Limited)
		}
		for round := range 3 {
			if round > 0 {
				time.Sleep(150 * time.Millisecond)
			}
			for _, d := range dsts {
				for _, port := range wol.Ports {
					if err := wol.Send(from, d, port, packet); err != nil {
						use.Error = err.Error()
						continue
					}
					use.Sent++
				}
			}
		}
		if len(dsts) == 0 {
			use.Error = "the subnet has no broadcast address"
		}
		out = append(out, use)
	}
	return out
}

// serverIPv4Nets maps the server's own IPv4 networks to its address there.
func serverIPv4Nets() map[netip.Prefix]netip.Addr {
	out := map[netip.Prefix]netip.Addr{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP.To4())
		if !ok || ip.IsLoopback() {
			continue
		}
		ones, _ := ipn.Mask.Size()
		out[netip.PrefixFrom(ip, ones).Masked()] = ip
	}
	return out
}

func nonNilStringSlice(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// handleListWakeRuns answers GET /api/wake/runs (?agent_id= for one
// endpoint's, ?limit=).
func (s *Server) handleListWakeRuns(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	agentID := r.URL.Query().Get("agent_id")
	runs, err := s.store.ListWakeRuns(r.Context(), agentID, limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, wakeRunsResponse{Runs: runs})
}

// handleGetWakeRun answers GET /api/wake/runs/{id}.
func (s *Server) handleGetWakeRun(w http.ResponseWriter, r *http.Request) {
	run, targets, err := s.store.GetWakeRun(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if run == nil {
		http.Error(w, "no such wake run", http.StatusNotFound)
		return
	}
	writeJSONResponse(w, wakeRunResponse{Run: *run, Targets: targets})
}

// handleWakeSettings answers GET and PUT /api/wake/settings.
func (s *Server) handleWakeSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var in wakeSettings
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		who := auth.CurrentUser(r.Context()).Username
		if err := s.store.SetSetting(r.Context(), wakeServerFallbackKey, strconv.FormatBool(in.ServerFallback), who); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.audit(r.Context(), auditEvent{Action: "settings.wake", Actor: who, Target: "Wake-on-LAN",
			Detail: map[string]any{"server_fallback": in.ServerFallback}})
	}
	writeJSONResponse(w, wakeSettings{ServerFallback: s.wakeServerFallback(r.Context())})
}

// wakeWatchLoop settles waiting wake targets every few seconds and prunes
// runs older than 90 days once an hour.
func (s *Server) wakeWatchLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	lastPrune := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if woke, expired, err := s.store.SettleWakeTargets(ctx, time.Now().UTC()); err != nil {
			s.logger.Warn("settle wake targets failed", "error", err)
		} else if woke+expired > 0 {
			s.logger.Info("wake targets settled", "woke", woke, "not_woken", expired)
		}
		if time.Since(lastPrune) > time.Hour {
			lastPrune = time.Now()
			if err := s.store.PruneWakeRuns(ctx, time.Now().Add(-90*24*time.Hour)); err != nil {
				s.logger.Warn("prune wake runs failed", "error", err)
			}
		}
	}
}
