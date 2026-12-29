package agent

// Wake-on-LAN relay: this endpoint sends magic packets onto a subnet it is
// itself attached to, for a machine there that is asleep. The server picks
// relays (internal/server/wake_api.go); this side decides only whether it
// can do what was asked, and refuses anything else.
//
// What a relay will send is deliberately narrow, because a command that
// sends packets is a command that could be aimed: the destination is never
// taken from the server. It is the broadcast address of one of this
// endpoint's own IPv4 networks plus the limited broadcast, or for one of its
// IPv6 networks the all-nodes group of that link, always out of that
// interface, on the two Wake-on-LAN ports, and the payload is always a
// magic packet for a unicast MAC. A subnet this endpoint is not on is
// refused, not routed. Commands are bounded in size and rate.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/wol"
)

const (
	// wakeRepeats is how many times each packet is sent. UDP broadcast has
	// no delivery guarantee and a switch port coming out of power saving
	// can drop the first frame, so every tool repeats; three is common.
	wakeRepeats   = 3
	wakeRepeatGap = 150 * time.Millisecond
	// wakeRateTargets bounds targets per wakeRateWindow, across commands,
	// so a server (or someone holding it) cannot turn relays into a flood.
	wakeRateTargets = 256
	wakeRateWindow  = time.Minute
)

// wakeIface is one address of an up, non-loopback interface.
type wakeIface struct {
	Name   string
	Addr   netip.Addr
	Prefix netip.Prefix // masked
}

// wakeRelay holds what a relay needs: how to list its own networks, how
// to send, and the rate window. Fields are replaced in tests.
type wakeRelay struct {
	mu     sync.Mutex
	recent []time.Time

	ifaces func() ([]wakeIface, error)
	send   func(local, dst netip.Addr, port int, packet []byte) error
	sleep  func(time.Duration)
	now    func() time.Time
}

func newWakeRelay() *wakeRelay {
	return &wakeRelay{ifaces: localWakeIfaces, send: wol.Send, sleep: time.Sleep, now: time.Now}
}

// localWakeIfaces lists this machine's networks on up, non-loopback
// interfaces, from the standard library so it works on every OS.
func localWakeIfaces() ([]wakeIface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var out []wakeIface
	var links []linkPrefix
	linksRead := false
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var lone []netip.Prefix
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			p, ok := ipNetPrefix(ipn)
			if ok && ifc.Flags&net.FlagMulticast != 0 && p.Addr().Is6() && p.Bits() == 128 {
				lone = append(lone, p)
				continue
			}
			if !ok || (!p.Addr().Is4() && (ifc.Flags&net.FlagMulticast == 0 || !wakeIPv6(p))) {
				continue
			}
			out = append(out, wakeIface{Name: ifc.Name, Addr: p.Addr(), Prefix: p.Masked()})
		}
		if len(lone) > 0 && !linksRead {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			links, linksRead = onLinkPrefixes(ctx), true
			cancel()
		}
		for _, p := range loneNetworks(ifc.Name, lone, links) {
			for _, a := range lone {
				if p.Contains(a.Addr()) {
					out = append(out, wakeIface{Name: ifc.Name, Addr: a.Addr(), Prefix: p})
					break
				}
			}
		}
	}
	return out, nil
}

// wakeIPv6 reports whether p is an IPv6 network two machines can be matched
// on. Link-local addresses are left out: every link has the same prefix, so
// sharing it says nothing.
func wakeIPv6(p netip.Prefix) bool {
	a := p.Addr()
	return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() && p.Bits() > 0 && p.Bits() < 127
}

func parsePrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	return p, err == nil
}

func ipNetPrefix(n *net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	ones, bits := n.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	if addr.Is4() && bits == 128 {
		ones -= 96
	}
	return netip.PrefixFrom(addr, ones), true
}

// admit takes n targets from the rate window and returns how many may go.
func (w *wakeRelay) admit(n int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	cut := w.now().Add(-wakeRateWindow)
	kept := w.recent[:0]
	for _, t := range w.recent {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	w.recent = kept
	allowed := min(n, max(0, wakeRateTargets-len(w.recent)))
	now := w.now()
	for range allowed {
		w.recent = append(w.recent, now)
	}
	return allowed
}

// run carries out one wake_on_lan command.
func (w *wakeRelay) run(ctx context.Context, job *proto.WakeJob) proto.AgentCommandResult {
	if job == nil || len(job.Targets) == 0 {
		return proto.AgentCommandResult{OK: false, Error: "wake_on_lan needs at least one target"}
	}
	if len(job.Targets) > proto.WakeMaxTargets {
		return proto.AgentCommandResult{OK: false, Error: fmt.Sprintf("wake_on_lan takes at most %d targets per command, got %d", proto.WakeMaxTargets, len(job.Targets))}
	}
	ifaces, err := w.ifaces()
	if err != nil {
		return proto.AgentCommandResult{OK: false, Error: err.Error()}
	}
	allowed := w.admit(len(job.Targets))
	res := &proto.WakeResult{Targets: make([]proto.WakeTargetResult, 0, len(job.Targets))}
	type planned struct {
		i      int
		ifc    wakeIface
		dsts   []netip.Addr
		packet []byte
	}
	var plan []planned
	seen := map[string]bool{}
	for i, t := range job.Targets {
		r := proto.WakeTargetResult{MAC: t.MAC, Subnet: t.Subnet}
		res.Targets = append(res.Targets, r)
		if i >= allowed {
			res.Targets[i].Error = fmt.Sprintf("this relay has sent wakes for %d machines in the last minute, its limit; try again shortly", wakeRateTargets)
			continue
		}
		mac, err := wol.ParseMAC(t.MAC)
		if err != nil {
			res.Targets[i].Error = err.Error()
			continue
		}
		res.Targets[i].MAC = mac.String()
		secure, err := wol.ParseSecureOn(t.SecureOn)
		if err != nil {
			res.Targets[i].Error = err.Error()
			continue
		}
		want, err := netip.ParsePrefix(t.Subnet)
		if err != nil || (!want.Addr().Is4() && !wakeIPv6(want)) {
			res.Targets[i].Error = fmt.Sprintf("%q is not a network a relay can send to", t.Subnet)
			continue
		}
		want = want.Masked()
		ifc, ok := pickWakeIface(ifaces, want)
		if !ok {
			res.Targets[i].Error = "this endpoint has no address on " + want.String()
			continue
		}
		res.Targets[i].Interface, res.Targets[i].From = ifc.Name, ifc.Addr.String()
		key := mac.String() + "|" + want.String()
		if seen[key] {
			res.Targets[i].Error = "duplicate of an earlier target in this command"
			continue
		}
		seen[key] = true
		packet, err := wol.MagicPacket(mac, secure)
		if err != nil {
			res.Targets[i].Error = err.Error()
			continue
		}
		dsts := []netip.Addr{}
		if want.Addr().Is4() {
			if b, ok := wol.DirectedBroadcast(want); ok {
				dsts = append(dsts, b)
			}
			dsts = append(dsts, wol.Limited)
		} else {
			dsts = append(dsts, wol.AllNodes.WithZone(ifc.Name))
		}
		plan = append(plan, planned{i: i, ifc: ifc, dsts: dsts, packet: packet})
	}
	errs := map[int]error{}
	for round := range wakeRepeats {
		if round > 0 {
			if ctx.Err() != nil {
				break
			}
			w.sleep(wakeRepeatGap)
		}
		for _, p := range plan {
			for _, dst := range p.dsts {
				for _, port := range wol.Ports {
					if err := w.send(p.ifc.Addr, dst, port, p.packet); err != nil {
						errs[p.i] = err
						continue
					}
					res.Targets[p.i].Sent++
				}
			}
		}
	}
	for i, err := range errs {
		if res.Targets[i].Sent == 0 {
			res.Targets[i].Error = err.Error()
		} else {
			res.Targets[i].Error = "some packets failed: " + err.Error()
		}
	}
	sent := 0
	for _, t := range res.Targets {
		if t.Sent > 0 {
			sent++
		}
	}
	return proto.AgentCommandResult{OK: true, Wake: res,
		Output: fmt.Sprintf("sent magic packets for %d of %d machine(s)", sent, len(job.Targets))}
}

// pickWakeIface finds this endpoint's address in want. When several
// interfaces are on it (a bond and its member, say) the first listed wins.
func pickWakeIface(ifaces []wakeIface, want netip.Prefix) (wakeIface, bool) {
	for _, ifc := range ifaces {
		if ifc.Prefix == want {
			return ifc, true
		}
	}
	return wakeIface{}, false
}

func (a *Agent) wakeRelay() *wakeRelay {
	a.wakeOnce.Do(func() { a.wake = newWakeRelay() })
	return a.wake
}
