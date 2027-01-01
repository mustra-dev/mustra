package agent

// Network quarantine (host isolation): cutting an endpoint off the network
// while keeping it manageable.
//
// The rules (quarantine_rules.go) keep the broker, DHCP, DNS and the
// operator's exceptions and drop everything else. This file is the part
// that makes that safe to do remotely:
//
//   - State is written to the agent's store before any rule changes, and
//     the rules are re-applied at boot: nftables, iptables and pf rules do
//     not survive a restart, and a compromised machine should not be able
//     to leave quarantine by rebooting.
//   - After applying, the agent proves it can still reach the broker. If it
//     cannot within quarantineVerifyWindow, it removes the rules again and
//     reports the failure: a quarantine that also cut mustra off could only
//     be undone by someone at the machine.
//   - An apply the agent did not live to verify (it crashed, or the machine
//     restarted in that window) is undone at the next start, for the same
//     reason.
//   - Release removes only mustra's own table, chains, anchor or rule group.
//
// The command's immediate reply says only that the work started; the
// outcome is an AgentActionResult on the durable publisher, with the
// command's run and action IDs.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/mustra-dev/mustra/internal/proto"
)

const (
	quarantineStoreKey = "quarantine"
	// quarantineVerifyWindow is how long the agent tries to reach the
	// broker through new rules before rolling them back.
	quarantineVerifyWindow = 30 * time.Second
	// quarantineRefreshEvery is how often an active quarantine re-resolves
	// the broker and resolvers, so a broker whose address changes (a
	// failover, a new DHCP-assigned resolver) does not strand the endpoint,
	// and checks its rules are still there: someone with administrator
	// rights on a compromised machine can delete them, and a minute is as
	// long as that should buy them.
	quarantineRefreshEvery = time.Minute
	// quarantineCmdTimeout bounds one firewall command.
	quarantineCmdTimeout = 45 * time.Second
)

var errQuarantineUnsupported = errors.New(proto.QuarantineUnsupported)

// quarantineSaved is what a backend needs to undo its own changes,
// persisted before it makes them.
type quarantineSaved struct {
	Backend string `json:"backend"`
	// PFToken is the reference `pfctl -E` returned (macOS).
	PFToken string `json:"pf_token,omitempty"`
	// WinProfiles are the firewall profiles as they were (Windows).
	WinProfiles []winProfile `json:"win_profiles,omitempty"`
	// Note is something the operator should know about the last Apply. It
	// goes into the report, not the store.
	Note string `json:"-"`
}

// withNote adds a backend's note to a report's text.
func (s quarantineSaved) withNote(detail string) string {
	if s.Note == "" {
		return detail
	}
	return detail + ". " + s.Note
}

// quarantineState is the record in the agent's store.
type quarantineState struct {
	// Pending marks rules applied, or being applied, and not yet verified.
	// Found at start, it means the agent did not live to verify them, and
	// they are removed.
	Pending  bool                 `json:"pending"`
	Spec     proto.QuarantineSpec `json:"spec"`
	RunID    string               `json:"run_id"`
	ActionID string               `json:"action_id"`
	// Brokers and Resolvers are what was last applied: the refresh loop
	// compares against them, and they stand in when DNS cannot answer.
	Brokers   []string        `json:"brokers,omitempty"`
	Resolvers []string        `json:"resolvers,omitempty"`
	Saved     quarantineSaved `json:"saved"`
	AppliedAt time.Time       `json:"applied_at"`
}

// quarantineBackend is one platform's firewall.
type quarantineBackend interface {
	Name() string
	// Apply installs (or replaces) the rules. Anything it must remember to
	// undo them goes into saved, and persist is called before the first
	// change is made, so a crash mid-apply still leaves a way back.
	Apply(ctx context.Context, p quarantinePlan, saved *quarantineSaved, persist func() error) error
	// Release removes mustra's rules and restores what saved records.
	Release(ctx context.Context, saved quarantineSaved) error
	// Resolvers are the DNS servers the endpoint is configured with.
	Resolvers(ctx context.Context) []netip.Addr
	// Present reports whether mustra's rules are in place, so rules
	// removed behind the agent's back are put back.
	Present(ctx context.Context) bool
}

// quarantineHooks replace the agent's live dependencies in tests.
type quarantineHooks struct {
	backend func(pref string) (quarantineBackend, error)
	brokers func(ctx context.Context) ([]netip.AddrPort, error)
	probe   func(ctx context.Context, p quarantinePlan) error
	report  func(ctx context.Context, res proto.AgentActionResult)
	window  time.Duration
}

func (a *Agent) quarantineBackendFor(pref string) (quarantineBackend, error) {
	if a.qhooks.backend != nil {
		return a.qhooks.backend(pref)
	}
	return platformQuarantineBackend(pref, a.dataDir())
}

// --- store ---------------------------------------------------------------

func (s *Store) loadQuarantine() (*quarantineState, error) {
	var st *quarantineState
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(metaBucket).Get([]byte(quarantineStoreKey))
		if v == nil {
			return nil
		}
		st = &quarantineState{}
		return json.Unmarshal(v, st)
	})
	return st, err
}

func (s *Store) saveQuarantine(st quarantineState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Put([]byte(quarantineStoreKey), raw)
	})
}

func (s *Store) clearQuarantine() error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Delete([]byte(quarantineStoreKey))
	})
}

// --- commands ------------------------------------------------------------

// startQuarantine validates the command and starts the work. The reply is
// immediate; the outcome is reported once the rules are verified.
func (a *Agent) startQuarantine(ctx context.Context, cmd proto.AgentCommand) proto.AgentCommandResult {
	var spec proto.QuarantineSpec
	if cmd.Quarantine != nil {
		spec = *cmd.Quarantine
	}
	allow, err := parseQuarantineAllow(spec.Allow)
	if err != nil {
		return proto.AgentCommandResult{OK: false, Error: err.Error()}
	}
	pref := ""
	if st, _ := a.store.loadQuarantine(); st != nil {
		pref = st.Saved.Backend
	}
	be, err := a.quarantineBackendFor(pref)
	if err != nil {
		return quarantineRefusal(err)
	}
	if !a.quarantineMu.TryLock() {
		return proto.AgentCommandResult{OK: false, Error: "a quarantine change is already in progress on this endpoint"}
	}
	go func() {
		defer a.quarantineMu.Unlock()
		a.applyQuarantine(context.WithoutCancel(ctx), be, spec, allow, cmd.RunID, cmd.ActionID)
	}()
	return proto.AgentCommandResult{OK: true, Output: "quarantine started; the outcome is reported once the endpoint has checked it can still reach the control plane"}
}

// startQuarantineRelease starts removing the rules.
func (a *Agent) startQuarantineRelease(ctx context.Context, cmd proto.AgentCommand) proto.AgentCommandResult {
	st, err := a.store.loadQuarantine()
	if err != nil {
		return proto.AgentCommandResult{OK: false, Error: "reading the quarantine state: " + err.Error()}
	}
	pref := ""
	if st != nil {
		pref = st.Saved.Backend
	}
	be, err := a.quarantineBackendFor(pref)
	if err != nil {
		return quarantineRefusal(err)
	}
	if !a.quarantineMu.TryLock() {
		return proto.AgentCommandResult{OK: false, Error: "a quarantine change is already in progress on this endpoint"}
	}
	go func() {
		defer a.quarantineMu.Unlock()
		a.releaseQuarantine(context.WithoutCancel(ctx), be, cmd.RunID, cmd.ActionID)
	}()
	return proto.AgentCommandResult{OK: true, Output: "release started"}
}

func quarantineRefusal(err error) proto.AgentCommandResult {
	if errors.Is(err, errQuarantineUnsupported) {
		return proto.AgentCommandResult{OK: false, Error: proto.QuarantineUnsupported + " (" + runtime.GOOS + ")"}
	}
	return proto.AgentCommandResult{OK: false, Error: err.Error()}
}

func (a *Agent) quarantineResult(ctx context.Context, runID, actionID string, ok bool, detail string, rep proto.QuarantineReport) {
	res := proto.AgentActionResult{RunID: runID, ActionID: actionID, Kind: proto.KindQuarantine, OK: ok, Detail: detail, Quarantine: &rep}
	if a.qhooks.report != nil {
		a.qhooks.report(ctx, res)
		return
	}
	a.reportActionResult(ctx, res)
}

// applyQuarantine runs with quarantineMu held.
func (a *Agent) applyQuarantine(ctx context.Context, be quarantineBackend, spec proto.QuarantineSpec, allow []qAllow, runID, actionID string) {
	rep := proto.QuarantineReport{Op: "apply", Backend: be.Name()}
	fail := func(detail string) { a.quarantineResult(ctx, runID, actionID, false, detail, rep) }

	prev, err := a.store.loadQuarantine()
	if err != nil {
		fail("reading the quarantine state: " + err.Error())
		return
	}
	plan, err := a.buildQuarantinePlan(ctx, be, allow, prev)
	if err == nil {
		own := ownAddresses()
		if err = brokerIsHere(plan.Brokers, own); err == nil {
			err = localBroker(ctx, a.brokerID(), plan.Brokers, own)
		}
	}
	if err != nil {
		fail(err.Error())
		return
	}
	saved := quarantineSaved{Backend: be.Name()}
	if prev != nil && prev.Saved.Backend == be.Name() {
		// Already quarantined: what to restore is what was there before
		// the first apply, not the quarantine's own settings.
		saved = prev.Saved
	}
	st := quarantineState{Pending: true, Spec: spec, RunID: runID, ActionID: actionID, Saved: saved, AppliedAt: time.Now().UTC()}
	st.Brokers, st.Resolvers = planStrings(plan)
	persist := func() error { st.Saved = saved; return a.store.saveQuarantine(st) }
	if err := persist(); err != nil {
		fail("recording the quarantine before applying it: " + err.Error())
		return
	}
	a.logger.Warn("applying network quarantine", "backend", be.Name(), "brokers", st.Brokers, "resolvers", st.Resolvers, "exceptions", len(allow))
	if err := be.Apply(ctx, plan, &saved, persist); err != nil {
		rerr := be.Release(ctx, saved)
		rep.RolledBack = true
		detail := "applying the quarantine rules failed: " + err.Error()
		if rerr != nil {
			rep.Active = true
			detail += "; removing what was applied also failed: " + rerr.Error()
			_ = persist() // still pending: the next start tries again
		} else {
			_ = a.store.clearQuarantine()
			detail += "; nothing was left in place"
		}
		a.logger.Error("network quarantine failed", "error", detail)
		fail(detail)
		return
	}
	if err := a.verifyQuarantine(ctx, plan); err != nil {
		rerr := be.Release(ctx, saved)
		rep.RolledBack = true
		detail := "the endpoint could not reach the control plane through the quarantine rules (" + err.Error() + "), so they were rolled back"
		if rerr != nil {
			rep.Active = true
			detail += "; the rollback failed: " + rerr.Error()
			_ = persist()
		} else {
			_ = a.store.clearQuarantine()
		}
		a.logger.Error("network quarantine rolled back", "error", detail)
		fail(detail)
		return
	}
	st.Pending = false
	st.Saved = saved
	if err := a.store.saveQuarantine(st); err != nil {
		// The rules are in place and verified; only the boot re-apply is at
		// risk, and the report says so.
		a.logger.Error("recording the verified quarantine failed", "error", err)
	}
	rep.Active = true
	rep.Kept = plan.kept()
	a.logger.Warn("network quarantine in place", "backend", be.Name())
	a.quarantineResult(ctx, runID, actionID, true, saved.withNote("Quarantined: only the control plane, DHCP, DNS and the listed exceptions are reachable"), rep)
}

// releaseQuarantine runs with quarantineMu held. It is idempotent: with no
// recorded quarantine it still removes any rules of mustra's that remain.
func (a *Agent) releaseQuarantine(ctx context.Context, be quarantineBackend, runID, actionID string) {
	rep := proto.QuarantineReport{Op: "release", Backend: be.Name()}
	st, err := a.store.loadQuarantine()
	if err != nil {
		rep.Active = true
		a.quarantineResult(ctx, runID, actionID, false, "reading the quarantine state: "+err.Error(), rep)
		return
	}
	saved := quarantineSaved{Backend: be.Name()}
	if st != nil {
		saved = st.Saved
	}
	if err := be.Release(ctx, saved); err != nil {
		rep.Active = st != nil
		a.logger.Error("releasing network quarantine failed", "error", err)
		a.quarantineResult(ctx, runID, actionID, false, "removing the quarantine rules failed: "+err.Error(), rep)
		return
	}
	if err := a.store.clearQuarantine(); err != nil {
		a.logger.Error("clearing the quarantine record failed", "error", err)
	}
	a.logger.Warn("network quarantine released", "backend", be.Name())
	detail := "Released: the quarantine rules were removed"
	if st == nil {
		detail = "Released: this endpoint had no quarantine recorded; any rules of mustra's left over were removed"
	}
	a.quarantineResult(ctx, runID, actionID, true, detail, rep)
}

// ReleaseQuarantineForUninstall lifts a quarantine this endpoint is in, for the
// uninstaller, once the service is stopped. The rules are the firewall's, not
// the agent's: left behind they kept the machine cut off, across restarts on
// Windows, with no agent left that the console could tell to release it.
//
// An error means a quarantine is still in place. A database that cannot be
// read is only a warning: it would never become readable, and an agent that
// was not in quarantine could then not be uninstalled at all.
func ReleaseQuarantineForUninstall(dataDir string) (released bool, warning string, err error) {
	released, err = releaseForUninstall(dataDir, platformQuarantineBackend)
	if errors.Is(err, errQuarantineUnknown) {
		return false, err.Error(), nil
	}
	return released, "", err
}

var errQuarantineUnknown = errors.New("could not tell whether this endpoint is in network quarantine; if it has no network afterwards, remove mustra's firewall rules")

func releaseForUninstall(dataDir string, backend func(pref, dataDir string) (quarantineBackend, error)) (bool, error) {
	path := filepath.Join(dataDir, "mustra-agent.db")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	store, err := OpenStore(path)
	if err != nil {
		return false, fmt.Errorf("%w: %w", errQuarantineUnknown, err)
	}
	defer store.Close()
	st, err := store.loadQuarantine()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errQuarantineUnknown, err)
	}
	if st == nil {
		return false, nil
	}
	be, err := backend(st.Saved.Backend, dataDir)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*quarantineCmdTimeout)
	defer cancel()
	if err := be.Release(ctx, st.Saved); err != nil {
		return false, err
	}
	return true, store.clearQuarantine()
}

// verifyQuarantine waits for the broker to be reachable through the rules.
func (a *Agent) verifyQuarantine(ctx context.Context, p quarantinePlan) error {
	window := quarantineVerifyWindow
	if a.qhooks.window > 0 {
		window = a.qhooks.window
	}
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	probe := a.probeBroker
	if a.qhooks.probe != nil {
		probe = a.qhooks.probe
	}
	var last error
	for {
		if last = probe(ctx, p); last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return last
		case <-time.After(2 * time.Second):
		}
	}
}

// probeBroker succeeds when a new TCP connection to one of the broker's
// addresses opens and the agent's own NATS connection answers a round trip.
// Both: the live connection proves the existing session survives, the new
// one that a reconnect would.
func (a *Agent) probeBroker(ctx context.Context, p quarantinePlan) error {
	var dialErr error = errors.New("no broker address to try")
	dialed := false
	for _, b := range p.Brokers {
		d := net.Dialer{Timeout: 3 * time.Second}
		c, err := d.DialContext(ctx, "tcp", b.String())
		if err == nil {
			c.Close()
			dialed = true
			break
		}
		dialErr = err
	}
	if !dialed {
		return fmt.Errorf("no broker address accepted a connection: %w", dialErr)
	}
	a.deployMu.Lock()
	nc := a.nc
	a.deployMu.Unlock()
	if nc == nil {
		return nil // at boot, before connecting: the dial is the proof there is
	}
	if !nc.IsConnected() {
		return errors.New("the agent's connection to the broker is down")
	}
	if err := nc.FlushTimeout(5 * time.Second); err != nil {
		return fmt.Errorf("the broker did not answer: %w", err)
	}
	return nil
}

// --- the plan ------------------------------------------------------------

// buildQuarantinePlan resolves the broker and the resolvers now. When DNS
// cannot answer (it may be what is being cut), the addresses last applied
// stand in; with none at all the quarantine is refused, since it would cut
// the endpoint off for good.
func (a *Agent) buildQuarantinePlan(ctx context.Context, be quarantineBackend, allow []qAllow, prev *quarantineState) (quarantinePlan, error) {
	resolve := a.resolveBrokers
	if a.qhooks.brokers != nil {
		resolve = a.qhooks.brokers
	}
	brokers, err := resolve(ctx)
	if len(brokers) == 0 && prev != nil {
		brokers = parseAddrPorts(prev.Brokers)
	}
	if len(brokers) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return quarantinePlan{}, fmt.Errorf("could not resolve the control plane's broker, so a quarantine would cut this endpoint off: %w", err)
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	resolvers := be.Resolvers(rctx)
	cancel()
	if len(resolvers) == 0 && prev != nil {
		resolvers = parseAddrs(prev.Resolvers)
	}
	return quarantinePlan{Brokers: brokers, Resolvers: resolvers, Allow: allow}.normalize(), nil
}

// brokerIsHere refuses a quarantine on the machine the broker runs on: its
// own connection would survive over loopback, and be verified, while every
// other endpoint was cut off from mustra.
func brokerIsHere(brokers []netip.AddrPort, own map[string]bool) error {
	for _, b := range brokers {
		ip := b.Addr().Unmap().WithZone("")
		if ip.IsLoopback() || ip.IsUnspecified() || own[ip.String()] {
			return fmt.Errorf("this endpoint reaches mustra's message broker at its own address %s, so it runs the broker (or a proxy to it) and isolating it could cut every endpoint off from mustra; nothing was changed", ip)
		}
	}
	return nil
}

// brokerHostPorts lists the broker URLs the agent may connect to: its
// configured ones and, once connected, those the cluster advertised.
func (a *Agent) brokerHostPorts() []string {
	urls := strings.Split(a.cfg.NATSURL, ",")
	a.deployMu.Lock()
	nc := a.nc
	a.deployMu.Unlock()
	if nc != nil {
		urls = append(urls, nc.Servers()...)
		if u := nc.ConnectedUrl(); u != "" {
			urls = append(urls, u)
		}
	}
	return brokerEndpoints(urls)
}

// brokerEndpoints turns NATS URLs into host:port, with each scheme's
// default port.
func brokerEndpoints(urls []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "nats://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			switch strings.ToLower(u.Scheme) {
			case "ws":
				port = "80"
			case "wss":
				port = "443"
			default:
				port = "4222"
			}
		}
		hp := net.JoinHostPort(u.Hostname(), port)
		if !seen[hp] {
			seen[hp] = true
			out = append(out, hp)
		}
	}
	return out
}

// resolveBrokers resolves every broker host to all of its addresses.
func (a *Agent) resolveBrokers(ctx context.Context) ([]netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out []netip.AddrPort
	var lastErr error
	for _, hp := range a.brokerHostPorts() {
		host, ps, err := net.SplitHostPort(hp)
		if err != nil {
			continue
		}
		port, err := strconv.ParseUint(ps, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			out = append(out, netip.AddrPortFrom(ip, uint16(port)))
			continue
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			lastErr = err
			continue
		}
		for _, ip := range ips {
			out = append(out, netip.AddrPortFrom(ip, uint16(port)))
		}
	}
	return out, lastErr
}

func planStrings(p quarantinePlan) (brokers, resolvers []string) {
	for _, b := range p.Brokers {
		brokers = append(brokers, b.String())
	}
	for _, r := range p.Resolvers {
		resolvers = append(resolvers, r.String())
	}
	return brokers, resolvers
}

func parseAddrPorts(in []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range in {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, ap)
		}
	}
	return out
}

func parseAddrs(in []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range in {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, ip)
		}
	}
	return out
}

// parseResolvConf reads the nameserver lines of a resolv.conf.
func parseResolvConf(text string) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, ip.WithZone(""))
			}
		}
	}
	return out
}

// --- boot and refresh ----------------------------------------------------

// resumeQuarantine runs at start, before the agent connects: a quarantined
// endpoint is isolated again before anything else on it gets the network
// back for long. Its outcome is reported once the publisher exists
// (flushQuarantineBootReport).
func (a *Agent) resumeQuarantine(ctx context.Context) {
	st, err := a.store.loadQuarantine()
	if err != nil || st == nil {
		if err != nil {
			a.logger.Error("reading the quarantine state at start failed", "error", err)
		}
		return
	}
	a.quarantineMu.Lock()
	defer a.quarantineMu.Unlock()
	be, err := a.quarantineBackendFor(st.Saved.Backend)
	if err != nil {
		a.logger.Error("a quarantine is recorded but cannot be re-applied here", "error", err)
		a.setBootReport(st, false, "the quarantine could not be re-applied after a restart: "+err.Error(),
			proto.QuarantineReport{Op: "reapply", Backend: st.Saved.Backend})
		return
	}
	if st.Pending {
		// Never verified: the agent may have died because the rules cut it
		// off. Undo rather than risk an endpoint nobody can reach.
		rep := proto.QuarantineReport{Op: "reapply", Backend: be.Name(), RolledBack: true}
		if err := be.Release(ctx, st.Saved); err != nil {
			rep.Active = true
			a.setBootReport(st, false, "the agent restarted before the quarantine was verified, and removing it failed: "+err.Error(), rep)
			return
		}
		_ = a.store.clearQuarantine()
		a.logger.Warn("removed a quarantine that was never verified")
		a.setBootReport(st, false, "the agent restarted before the quarantine was verified, so it was removed", rep)
		return
	}
	allow, _ := parseQuarantineAllow(st.Spec.Allow)
	plan, err := a.buildQuarantinePlan(ctx, be, allow, st)
	rep := proto.QuarantineReport{Op: "reapply", Backend: be.Name()}
	if err == nil {
		saved := st.Saved
		// pf's enable reference did not survive the restart; take a new one.
		saved.PFToken = ""
		persist := func() error { st.Saved = saved; return a.store.saveQuarantine(*st) }
		err = be.Apply(ctx, plan, &saved, persist)
		if err == nil {
			st.Saved = saved
			st.Brokers, st.Resolvers = planStrings(plan)
			_ = a.store.saveQuarantine(*st)
			rep.Active = true
			rep.Kept = plan.kept()
			a.logger.Warn("network quarantine re-applied at start", "backend", be.Name())
			a.setBootReport(st, true, saved.withNote("Quarantine re-applied after the agent restarted"), rep)
			return
		}
	}
	// The record stays: the rules may be partly in place, and an operator's
	// release is what clears it.
	rep.Active = false
	a.logger.Error("re-applying the network quarantine at start failed", "error", err)
	a.quarantineLapse = "re-applying the quarantine after a restart failed, so the endpoint may not be isolated: " + err.Error()
	a.setBootReport(st, false, a.quarantineLapse, rep)
}

func (a *Agent) setBootReport(st *quarantineState, ok bool, detail string, rep proto.QuarantineReport) {
	a.quarantineBoot = &proto.AgentActionResult{RunID: st.RunID, ActionID: st.ActionID, Kind: proto.KindQuarantine, OK: ok, Detail: detail, Quarantine: &rep}
}

// flushQuarantineBootReport sends what resumeQuarantine found, once the
// durable publisher exists.
func (a *Agent) flushQuarantineBootReport(ctx context.Context) {
	a.quarantineMu.Lock()
	res := a.quarantineBoot
	a.quarantineBoot = nil
	a.quarantineMu.Unlock()
	if res == nil {
		return
	}
	a.quarantineResult(ctx, res.RunID, res.ActionID, res.OK, res.Detail, *res.Quarantine)
}

// quarantineRefreshLoop keeps an active quarantine's addresses current.
func (a *Agent) quarantineRefreshLoop(ctx context.Context) {
	t := time.NewTicker(quarantineRefreshEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.refreshQuarantine(ctx)
	}
}

func (a *Agent) refreshQuarantine(ctx context.Context) {
	if !a.quarantineMu.TryLock() {
		return // a change is in progress; it resolves for itself
	}
	defer a.quarantineMu.Unlock()
	st, err := a.store.loadQuarantine()
	if err != nil || st == nil || st.Pending {
		return
	}
	be, err := a.quarantineBackendFor(st.Saved.Backend)
	if err != nil {
		return
	}
	allow, _ := parseQuarantineAllow(st.Spec.Allow)
	plan, err := a.buildQuarantinePlan(ctx, be, allow, st)
	if err != nil {
		return
	}
	old := quarantinePlan{Brokers: parseAddrPorts(st.Brokers), Resolvers: parseAddrs(st.Resolvers), Allow: allow}.normalize()
	present := be.Present(ctx)
	if plan.equal(old) && present {
		if a.quarantineLapse != "" {
			a.quarantineLapse = ""
			a.quarantineResult(ctx, st.RunID, st.ActionID, true, "The quarantine is in force again",
				proto.QuarantineReport{Op: "reapply", Backend: be.Name(), Active: true, Kept: plan.kept()})
		}
		return
	}
	if !present && a.quarantineLapse == "" {
		a.logger.Warn("the quarantine rules were removed or overridden outside mustra; re-applying them", "backend", be.Name())
	}
	saved := st.Saved
	persist := func() error { st.Saved = saved; return a.store.saveQuarantine(*st) }
	if err := be.Apply(ctx, plan, &saved, persist); err != nil {
		// An address change leaves the previous rules in force (every
		// backend replaces atomically or not at all), so trying again next
		// time is enough. Missing rules are an endpoint that is not
		// isolated, which the console must show.
		a.logger.Warn("re-applying the quarantine failed", "error", err)
		detail := "the quarantine rules were removed or overridden outside mustra, and re-applying them failed, so the endpoint may not be isolated: " + err.Error()
		if errors.Is(err, errFirewallPolicy) {
			detail = "the quarantine is no longer in force: " + err.Error()
		}
		// Once per reason: a policy stays for days, and every report raises
		// a notification.
		if !present && detail != a.quarantineLapse {
			a.quarantineLapse = detail
			a.quarantineResult(ctx, st.RunID, st.ActionID, false, detail,
				proto.QuarantineReport{Op: "reapply", Backend: be.Name()})
		}
		return
	}
	a.quarantineLapse = ""
	st.Saved = saved
	st.Brokers, st.Resolvers = planStrings(plan)
	_ = a.store.saveQuarantine(*st)
	if !present {
		a.quarantineResult(ctx, st.RunID, st.ActionID, true,
			saved.withNote("The quarantine rules were removed or overridden outside mustra and have been re-applied"),
			proto.QuarantineReport{Op: "reapply", Backend: be.Name(), Active: true, Kept: plan.kept()})
		return
	}
	a.logger.Info("quarantine addresses updated", "brokers", st.Brokers, "resolvers", st.Resolvers)
}

// --- running firewall commands --------------------------------------------

// runQuarantineCmd runs one firewall command with stdin, returning its
// combined output, and the output in the error when it fails.
func runQuarantineCmd(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, quarantineCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("%s: %w: %s", name, err, truncate(text, 600))
		}
		return text, fmt.Errorf("%s: %w", name, err)
	}
	return text, nil
}

// parseScutilDNS reads the nameservers in `scutil --dns` output (macOS),
// lines like "  nameserver[0] : 192.0.2.53".
func parseScutilDNS(text string) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok || !strings.HasPrefix(strings.TrimSpace(k), "nameserver[") {
			continue
		}
		if ip, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
			out = append(out, ip.WithZone(""))
		}
	}
	return out
}
