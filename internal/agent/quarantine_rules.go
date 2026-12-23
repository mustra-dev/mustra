package agent

// Network quarantine: the rules themselves, as pure functions from a plan
// to the text each firewall reads. Kept free of build tags and of any I/O
// so every platform's rules are unit-tested on every platform; the
// per-OS files only run what is generated here.
//
// The shape is the same everywhere: allow loopback, DHCP, IPv6 neighbour
// discovery, the broker's addresses on its port, DNS to the configured
// resolvers and the operator's exceptions; drop everything else in both
// directions. Two properties matter more than the details:
//
//   - The rules never loosen anybody else's. An nftables table is its own
//     hook, and an accept there does not overrule a drop in another table;
//     the iptables chain RETURNs allowed traffic to the rules that follow
//     rather than ACCEPTing it past them; pf rules live in their own anchor.
//   - Nothing "established" is allowed as such. An attacker's session that
//     was open before the quarantine is exactly what it exists to cut.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

const (
	quarantineNftTable    = "mustra_quarantine"
	quarantineIPTChainIn  = "MUSTRA-QUARANTINE-IN"
	quarantineIPTChainOut = "MUSTRA-QUARANTINE-OUT"
	quarantineIPTChainFwd = "MUSTRA-QUARANTINE-FWD"
	// quarantinePFAnchor sits under com.apple/ because macOS's stock
	// /etc/pf.conf evaluates `anchor "com.apple/*"` and nothing else: an
	// anchor the main ruleset does not reference is loaded and never
	// consulted. "000." sorts it ahead of Apple's own numbered anchors, so
	// none of their quick passes is reached first.
	quarantinePFAnchor = "com.apple/000.com.mustra.quarantine"
	// quarantineWinGroup is the Windows Firewall rule group: everything
	// mustra adds carries it, and release removes the group and nothing else.
	quarantineWinGroup = "Mustra Quarantine"
)

// qAllow is a validated proto.QuarantineAllow.
type qAllow struct {
	Prefix netip.Prefix
	Port   uint16 // 0: every port
	Proto  string // "tcp", "udp" or "" (both, or every protocol without a port)
}

// quarantinePlan is everything the rules are built from. The broker
// addresses and resolvers are resolved on the endpoint when the rules are
// applied; the exceptions come from the operator.
type quarantinePlan struct {
	Brokers   []netip.AddrPort
	Resolvers []netip.Addr
	Allow     []qAllow
}

// parseQuarantineAllow validates the operator's exceptions (the same
// rules the server applied before sending them) and parses them.
func parseQuarantineAllow(in []proto.QuarantineAllow) ([]qAllow, error) {
	norm, err := proto.NormalizeQuarantineAllow(in)
	if err != nil {
		return nil, err
	}
	out := make([]qAllow, 0, len(norm))
	for _, a := range norm {
		p, err := netip.ParsePrefix(a.CIDR)
		if err != nil {
			return nil, err
		}
		out = append(out, qAllow{Prefix: p, Port: uint16(a.Port), Proto: a.Protocol})
	}
	return out, nil
}

// protos is the protocols an exception's port rules are written for.
func (a qAllow) protos() []string {
	if a.Proto != "" {
		return []string{a.Proto}
	}
	return []string{"tcp", "udp"}
}

// normalize sorts and deduplicates, so the same inputs always produce the
// same rules: the refresh loop compares plans to decide whether to rewrite.
func (p quarantinePlan) normalize() quarantinePlan {
	out := quarantinePlan{Allow: slices.Clone(p.Allow)}
	seenB := map[netip.AddrPort]bool{}
	for _, b := range p.Brokers {
		b = netip.AddrPortFrom(b.Addr().Unmap().WithZone(""), b.Port())
		if !seenB[b] && b.Addr().IsValid() && b.Port() != 0 {
			seenB[b] = true
			out.Brokers = append(out.Brokers, b)
		}
	}
	seenR := map[netip.Addr]bool{}
	for _, r := range p.Resolvers {
		r = r.Unmap().WithZone("")
		// A loopback resolver (systemd-resolved's stub, say) is reached
		// over loopback, which is allowed anyway.
		if !seenR[r] && r.IsValid() && !r.IsLoopback() && !r.IsUnspecified() {
			seenR[r] = true
			out.Resolvers = append(out.Resolvers, r)
		}
	}
	slices.SortFunc(out.Brokers, func(a, b netip.AddrPort) int { return a.Compare(b) })
	slices.SortFunc(out.Resolvers, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// equal compares two normalized plans.
func (p quarantinePlan) equal(o quarantinePlan) bool {
	return slices.Equal(p.Brokers, o.Brokers) && slices.Equal(p.Resolvers, o.Resolvers) && slices.Equal(p.Allow, o.Allow)
}

// kept is what the report lists as still reachable.
func (p quarantinePlan) kept() []string {
	var out []string
	for _, b := range p.Brokers {
		out = append(out, "broker "+b.String())
	}
	for _, r := range p.Resolvers {
		out = append(out, "dns "+r.String())
	}
	for _, a := range p.Allow {
		s := "allow " + a.Prefix.String()
		if a.Port != 0 {
			s += " port " + strconv.Itoa(int(a.Port))
		}
		if a.Proto != "" {
			s += " " + a.Proto
		}
		out = append(out, s)
	}
	return out
}

// --- nftables -------------------------------------------------------------

func nftFamily(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}

// nftQuarantineScript is an `nft -f -` script that replaces the quarantine
// table atomically: declaring the table first makes the delete succeed
// whether or not it existed, and the whole file is one transaction.
func nftQuarantineScript(p quarantinePlan) string {
	var in, out []string
	in = append(in, `iif "lo" accept`)
	out = append(out, `oif "lo" accept`)
	// DHCP and DHCPv6, so the lease survives a long quarantine.
	out = append(out, "udp sport 68 udp dport 67 accept", "udp sport 546 udp dport 547 accept")
	in = append(in, "udp sport 67 udp dport 68 accept", "udp sport 547 udp dport 546 accept")
	// Without neighbour discovery IPv6 stops working altogether, broker
	// included.
	nd := "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"
	in = append(in, nd)
	out = append(out, nd)
	for _, b := range p.Brokers {
		f := nftFamily(b.Addr())
		out = append(out, fmt.Sprintf("%s daddr %s tcp dport %d accept", f, b.Addr(), b.Port()))
		in = append(in, fmt.Sprintf("%s saddr %s tcp sport %d accept", f, b.Addr(), b.Port()))
	}
	for _, r := range p.Resolvers {
		f := nftFamily(r)
		for _, l4 := range []string{"udp", "tcp"} {
			out = append(out, fmt.Sprintf("%s daddr %s %s dport 53 accept", f, r, l4))
			in = append(in, fmt.Sprintf("%s saddr %s %s sport 53 accept", f, r, l4))
		}
	}
	for _, a := range p.Allow {
		f := nftFamily(a.Prefix.Addr())
		pfx := a.Prefix.String()
		if a.Port == 0 {
			l4 := ""
			if a.Proto != "" {
				l4 = " meta l4proto " + a.Proto
			}
			out = append(out, fmt.Sprintf("%s daddr %s%s accept", f, pfx, l4))
			in = append(in, fmt.Sprintf("%s saddr %s%s accept", f, pfx, l4))
			continue
		}
		// The port may be either end: it covers connections the endpoint
		// opens to that port and connections opened to that port on it.
		for _, l4 := range a.protos() {
			out = append(out,
				fmt.Sprintf("%s daddr %s %s dport %d accept", f, pfx, l4, a.Port),
				fmt.Sprintf("%s daddr %s %s sport %d accept", f, pfx, l4, a.Port))
			in = append(in,
				fmt.Sprintf("%s saddr %s %s sport %d accept", f, pfx, l4, a.Port),
				fmt.Sprintf("%s saddr %s %s dport %d accept", f, pfx, l4, a.Port))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", quarantineNftTable, quarantineNftTable)
	fmt.Fprintf(&b, "table inet %s {\n", quarantineNftTable)
	chain := func(name, hook string, rules []string) {
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority -5; policy drop;\n", name, hook)
		for _, r := range rules {
			fmt.Fprintf(&b, "\t\t%s\n", r)
		}
		b.WriteString("\t}\n")
	}
	chain("input", "input", in)
	chain("output", "output", out)
	// Forwarded traffic (containers, VMs, a host acting as a router) is
	// isolated with the host.
	chain("forward", "forward", nil)
	b.WriteString("}\n")
	return b.String()
}

// nftQuarantineReleaseScript removes the table, and only the table. The
// declaration first makes it succeed when the table is already gone.
func nftQuarantineReleaseScript() string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n", quarantineNftTable, quarantineNftTable)
}

// --- iptables -------------------------------------------------------------

// iptablesQuarantineRestore is an `iptables-restore --noflush` (or
// ip6tables-restore) input for one family. Declaring a chain in noflush
// mode creates or empties it, so a re-apply replaces the rules. The jumps
// into the chains are inserted first in INPUT, OUTPUT and FORWARD; callers
// remove old jumps first (iptablesQuarantineRelease) so they never pile up.
func iptablesQuarantineRestore(p quarantinePlan, v6 bool) string {
	match := func(a netip.Addr) bool { return a.Is6() == v6 }
	var in, out []string
	in = append(in, "-i lo -j RETURN")
	out = append(out, "-o lo -j RETURN")
	if v6 {
		out = append(out, "-p udp --sport 546 --dport 547 -j RETURN")
		in = append(in, "-p udp --sport 547 --dport 546 -j RETURN")
		for _, t := range []int{133, 134, 135, 136} {
			r := fmt.Sprintf("-p ipv6-icmp --icmpv6-type %d -j RETURN", t)
			in = append(in, r)
			out = append(out, r)
		}
	} else {
		out = append(out, "-p udp --sport 68 --dport 67 -j RETURN")
		in = append(in, "-p udp --sport 67 --dport 68 -j RETURN")
	}
	host := func(a netip.Addr) string { return netip.PrefixFrom(a, a.BitLen()).String() }
	for _, b := range p.Brokers {
		if !match(b.Addr()) {
			continue
		}
		out = append(out, fmt.Sprintf("-d %s -p tcp --dport %d -j RETURN", host(b.Addr()), b.Port()))
		in = append(in, fmt.Sprintf("-s %s -p tcp --sport %d -j RETURN", host(b.Addr()), b.Port()))
	}
	for _, r := range p.Resolvers {
		if !match(r) {
			continue
		}
		for _, l4 := range []string{"udp", "tcp"} {
			out = append(out, fmt.Sprintf("-d %s -p %s --dport 53 -j RETURN", host(r), l4))
			in = append(in, fmt.Sprintf("-s %s -p %s --sport 53 -j RETURN", host(r), l4))
		}
	}
	for _, a := range p.Allow {
		if !match(a.Prefix.Addr()) {
			continue
		}
		pfx := a.Prefix.String()
		if a.Port == 0 {
			l4 := ""
			if a.Proto != "" {
				l4 = " -p " + a.Proto
			}
			out = append(out, fmt.Sprintf("-d %s%s -j RETURN", pfx, l4))
			in = append(in, fmt.Sprintf("-s %s%s -j RETURN", pfx, l4))
			continue
		}
		for _, l4 := range a.protos() {
			out = append(out,
				fmt.Sprintf("-d %s -p %s --dport %d -j RETURN", pfx, l4, a.Port),
				fmt.Sprintf("-d %s -p %s --sport %d -j RETURN", pfx, l4, a.Port))
			in = append(in,
				fmt.Sprintf("-s %s -p %s --sport %d -j RETURN", pfx, l4, a.Port),
				fmt.Sprintf("-s %s -p %s --dport %d -j RETURN", pfx, l4, a.Port))
		}
	}
	var b strings.Builder
	b.WriteString("*filter\n")
	for _, c := range []string{quarantineIPTChainIn, quarantineIPTChainOut, quarantineIPTChainFwd} {
		fmt.Fprintf(&b, ":%s - [0:0]\n", c)
	}
	for _, r := range in {
		fmt.Fprintf(&b, "-A %s %s\n", quarantineIPTChainIn, r)
	}
	for _, r := range out {
		fmt.Fprintf(&b, "-A %s %s\n", quarantineIPTChainOut, r)
	}
	for _, c := range []string{quarantineIPTChainIn, quarantineIPTChainOut, quarantineIPTChainFwd} {
		fmt.Fprintf(&b, "-A %s -j DROP\n", c)
	}
	fmt.Fprintf(&b, "-I INPUT 1 -j %s\n-I OUTPUT 1 -j %s\n-I FORWARD 1 -j %s\n",
		quarantineIPTChainIn, quarantineIPTChainOut, quarantineIPTChainFwd)
	b.WriteString("COMMIT\n")
	return b.String()
}

// iptablesQuarantineJumps are the (builtin chain, quarantine chain) pairs
// release unhooks before flushing and deleting the quarantine chains.
var iptablesQuarantineJumps = [][2]string{
	{"INPUT", quarantineIPTChainIn}, {"OUTPUT", quarantineIPTChainOut}, {"FORWARD", quarantineIPTChainFwd},
}

// iptablesQuarantineCleanup is the argv list that removes mustra's chains
// once their jumps are gone: each is flushed, then deleted. Failures mean
// the chain is not there, and are ignored by the caller.
func iptablesQuarantineCleanup(bin string) [][]string {
	var out [][]string
	for _, j := range iptablesQuarantineJumps {
		out = append(out, []string{bin, "-w", "-t", "filter", "-F", j[1]}, []string{bin, "-w", "-t", "filter", "-X", j[1]})
	}
	return out
}

// --- pf (macOS) -----------------------------------------------------------

// pfQuarantineRules is the anchor's ruleset. Every rule is quick, so the
// first match ends evaluation, and the last one drops whatever is left.
// TCP passes use "flags any" because the caller flushes existing states:
// the broker connection's next packet must be able to create a new one.
func pfQuarantineRules(p quarantinePlan) string {
	fam := func(a netip.Addr) string {
		if a.Is4() {
			return "inet"
		}
		return "inet6"
	}
	var r []string
	r = append(r,
		"pass quick on lo0 all",
		"pass out quick inet proto udp from any port 68 to any port 67",
		"pass in quick inet proto udp from any port 67 to any port 68",
		"pass out quick inet6 proto udp from any port 546 to any port 547",
		"pass in quick inet6 proto udp from any port 547 to any port 546",
		"pass quick inet6 proto icmp6 icmp6-type { routersol, routeradv, neighbrsol, neighbradv }",
	)
	for _, b := range p.Brokers {
		f := fam(b.Addr())
		r = append(r,
			fmt.Sprintf("pass out quick %s proto tcp to %s port %d flags any", f, b.Addr(), b.Port()),
			fmt.Sprintf("pass in quick %s proto tcp from %s port %d flags any", f, b.Addr(), b.Port()))
	}
	for _, res := range p.Resolvers {
		f := fam(res)
		r = append(r,
			fmt.Sprintf("pass out quick %s proto udp to %s port 53", f, res),
			fmt.Sprintf("pass out quick %s proto tcp to %s port 53 flags any", f, res))
	}
	for _, a := range p.Allow {
		f := fam(a.Prefix.Addr())
		pfx := a.Prefix.String()
		if a.Port == 0 {
			l4 := ""
			if a.Proto != "" {
				l4 = " proto " + a.Proto
			}
			r = append(r,
				fmt.Sprintf("pass out quick %s%s to %s", f, l4, pfx),
				fmt.Sprintf("pass in quick %s%s from %s", f, l4, pfx))
			continue
		}
		for _, l4 := range a.protos() {
			flags := ""
			if l4 == "tcp" {
				flags = " flags any"
			}
			r = append(r,
				fmt.Sprintf("pass out quick %s proto %s to %s port %d%s", f, l4, pfx, a.Port, flags),
				fmt.Sprintf("pass in quick %s proto %s from %s to any port %d%s", f, l4, pfx, a.Port, flags))
		}
	}
	r = append(r, "block drop quick all")
	return strings.Join(r, "\n") + "\n"
}

// pfEnableToken reads the reference token `pfctl -E` prints ("Token :
// 1234"). Releasing that token with `pfctl -X` disables pf again only if
// nothing else holds a reference, which restores whatever state pf was in.
func pfEnableToken(out string) (string, error) {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "token") {
			v = strings.TrimSpace(v)
			if _, err := strconv.ParseUint(v, 10, 64); err == nil {
				return v, nil
			}
		}
	}
	return "", errors.New("pfctl -E printed no enable token")
}

// --- Windows Firewall -----------------------------------------------------

// Windows Firewall cannot express "drop everything but these" on its own:
// a block default only applies when no allow rule matches, and the machine
// already has many allow rules (Core Networking, every installed app). A
// block rule, on the other hand, beats every allow rule, ours included. So
// the quarantine blocks by complement: block rules cover every remote
// address except the ones kept reachable, and the profiles' defaults block
// what no rule mentions. The residue is stated in the guide: a kept address
// is reachable on any port an existing allow rule permits, and link-local
// ICMPv6 stays open for neighbour discovery.

// winProfile is one firewall profile's settings as saved before the
// quarantine changes them, so release can put them back.
type winProfile struct {
	Name                  string `json:"Name"`
	Enabled               string `json:"Enabled"`
	DefaultInboundAction  string `json:"DefaultInboundAction"`
	DefaultOutboundAction string `json:"DefaultOutboundAction"`
}

// winProfileReadScript prints the persistent profile settings as JSON, the
// enums as their names (ConvertTo-Json would otherwise write numbers).
const winProfileReadScript = `$ErrorActionPreference = 'Stop'
@(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
  [pscustomobject]@{ Name = "$($_.Name)"; Enabled = "$($_.Enabled)";
    DefaultInboundAction = "$($_.DefaultInboundAction)"; DefaultOutboundAction = "$($_.DefaultOutboundAction)" }
}) | ConvertTo-Json -Compress`

// winPresentScript prints "present" when the quarantine's block rules are
// enabled and every profile is on with both defaults blocking.
const winPresentScript = `$r = @(Get-NetFirewallRule -Group 'Mustra Quarantine' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Block' })
$p = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' -or "$($_.DefaultInboundAction)" -ne 'Block' -or "$($_.DefaultOutboundAction)" -ne 'Block' })
if ($r.Count -ge 8 -and $p.Count -eq 0) { 'present' } else { 'missing' }`

// winResolverScript lists the DNS servers Windows is configured with.
const winResolverScript = `Get-DnsClientServerAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Sort-Object -Unique`

// validWinProfile refuses saved values outside the enums before they are
// written into a script: they came from disk, and the script runs as SYSTEM.
func validWinProfile(p winProfile) error {
	if !slices.Contains([]string{"Domain", "Private", "Public"}, p.Name) {
		return fmt.Errorf("unexpected firewall profile %q", p.Name)
	}
	if !slices.Contains([]string{"True", "False", "NotConfigured"}, p.Enabled) {
		return fmt.Errorf("unexpected Enabled value %q", p.Enabled)
	}
	for _, v := range []string{p.DefaultInboundAction, p.DefaultOutboundAction} {
		if !slices.Contains([]string{"Allow", "Block", "NotConfigured"}, v) {
			return fmt.Errorf("unexpected default action %q", v)
		}
	}
	return nil
}

// addrRange is an inclusive range of addresses of one family.
type addrRange struct{ lo, hi netip.Addr }

// complementRanges is every address of the family (IPv6 when v6) not in
// any of the prefixes, as Windows Firewall "lo-hi" ranges.
func complementRanges(prefixes []netip.Prefix, v6 bool) []string {
	var spans []addrRange
	for _, p := range prefixes {
		p = p.Masked()
		if p.Addr().Is6() != v6 {
			continue
		}
		spans = append(spans, addrRange{p.Addr(), lastAddr(p)})
	}
	slices.SortFunc(spans, func(a, b addrRange) int { return a.lo.Compare(b.lo) })
	first, last := netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255})
	if v6 {
		first = netip.IPv6Unspecified()
		var all [16]byte
		for i := range all {
			all[i] = 0xff
		}
		last = netip.AddrFrom16(all)
	}
	var out []string
	cur := first // the lowest address not yet covered or emitted
	done := false
	for _, s := range spans {
		if done {
			break
		}
		if s.hi.Less(cur) {
			continue // wholly inside what is already covered
		}
		if cur.Less(s.lo) {
			out = append(out, cur.String()+"-"+s.lo.Prev().String())
		}
		if s.hi == last {
			done = true
			continue
		}
		cur = s.hi.Next()
	}
	if !done {
		out = append(out, cur.String()+"-"+last.String())
	}
	return out
}

// lastAddr is the highest address in a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// complementPorts is every port in 1-65535 except those given, as ranges.
func complementPorts(ports []uint16) []string {
	ps := slices.Clone(ports)
	slices.Sort(ps)
	ps = slices.Compact(ps)
	var out []string
	next := 1
	for _, p := range ps {
		if int(p) < next {
			continue
		}
		if int(p) > next {
			out = append(out, portSpan(next, int(p)-1))
		}
		next = int(p) + 1
	}
	if next <= 65535 {
		out = append(out, portSpan(next, 65535))
	}
	return out
}

func portSpan(lo, hi int) string {
	if lo == hi {
		return strconv.Itoa(lo)
	}
	return strconv.Itoa(lo) + "-" + strconv.Itoa(hi)
}

// psList renders strings as a PowerShell array of single-quoted literals.
func psList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = psQuote(s)
	}
	return "@(" + strings.Join(q, ",") + ")"
}

// windowsQuarantineApplyScript builds the PowerShell that installs the
// quarantine. It removes the group's old rules first so a re-apply
// replaces them, refuses when Group Policy makes local rules inert (the
// quarantine would be a no-op that reports success), and finally enables
// every profile with both defaults set to block.
func windowsQuarantineApplyScript(p quarantinePlan) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	fmt.Fprintf(&b, "$g = %s\n", psQuote(quarantineWinGroup))
	b.WriteString(`foreach ($x in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
  if ("$($x.AllowLocalFirewallRules)" -eq 'False') { throw "Group Policy ignores local firewall rules on the $($x.Name) profile, so a quarantine cannot be applied here" }
}
Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule
function Add-QuarantineRule([string]$n, [hashtable]$a) { $a.Group = $g; $a.DisplayName = "$g - $n"; $a.Profile = 'Any'; New-NetFirewallRule @a | Out-Null }
`)
	rule := func(name string, args ...string) {
		fmt.Fprintf(&b, "Add-QuarantineRule %s @{%s}\n", psQuote(name), strings.Join(args, "; "))
	}
	// Allows: what default-block would otherwise stop.
	rule("DHCP out", "Direction='Outbound'", "Action='Allow'", "Protocol='UDP'", "LocalPort='68'", "RemotePort='67'")
	rule("DHCP in", "Direction='Inbound'", "Action='Allow'", "Protocol='UDP'", "LocalPort='68'", "RemotePort='67'")
	rule("DHCPv6 out", "Direction='Outbound'", "Action='Allow'", "Protocol='UDP'", "LocalPort='546'", "RemotePort='547'")
	rule("DHCPv6 in", "Direction='Inbound'", "Action='Allow'", "Protocol='UDP'", "LocalPort='546'", "RemotePort='547'")
	nd := "IcmpType=@('133','134','135','136')"
	rule("Neighbour discovery out", "Direction='Outbound'", "Action='Allow'", "Protocol='ICMPv6'", nd)
	rule("Neighbour discovery in", "Direction='Inbound'", "Action='Allow'", "Protocol='ICMPv6'", nd)
	for _, br := range p.Brokers {
		rule("broker "+br.String(), "Direction='Outbound'", "Action='Allow'", "Protocol='TCP'",
			"RemoteAddress="+psQuote(br.Addr().String()), "RemotePort="+psQuote(strconv.Itoa(int(br.Port()))))
	}
	for _, r := range p.Resolvers {
		for _, l4 := range []string{"UDP", "TCP"} {
			rule("DNS "+l4+" "+r.String(), "Direction='Outbound'", "Action='Allow'", "Protocol='"+l4+"'",
				"RemoteAddress="+psQuote(r.String()), "RemotePort='53'")
		}
	}
	for i, a := range p.Allow {
		name := fmt.Sprintf("allow %d %s", i+1, a.Prefix)
		addr := "RemoteAddress=" + psQuote(a.Prefix.String())
		if a.Port == 0 {
			l4 := "Protocol='Any'"
			if a.Proto != "" {
				l4 = "Protocol='" + strings.ToUpper(a.Proto) + "'"
			}
			rule(name+" out", "Direction='Outbound'", "Action='Allow'", l4, addr)
			rule(name+" in", "Direction='Inbound'", "Action='Allow'", l4, addr)
			continue
		}
		port := psQuote(strconv.Itoa(int(a.Port)))
		for _, l4 := range a.protos() {
			pr := "Protocol='" + strings.ToUpper(l4) + "'"
			rule(name+" "+l4+" out to port", "Direction='Outbound'", "Action='Allow'", pr, addr, "RemotePort="+port)
			rule(name+" "+l4+" in to port", "Direction='Inbound'", "Action='Allow'", pr, addr, "LocalPort="+port)
		}
	}
	// Blocks: everything outside the kept addresses, whatever other allow
	// rules say. Loopback is kept for completeness; Windows does not filter
	// it anyway.
	keep := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	for _, br := range p.Brokers {
		keep = append(keep, netip.PrefixFrom(br.Addr(), br.Addr().BitLen()))
	}
	for _, r := range p.Resolvers {
		keep = append(keep, netip.PrefixFrom(r, r.BitLen()))
	}
	for _, a := range p.Allow {
		keep = append(keep, a.Prefix)
	}
	others := append(complementRanges(keep, false), complementRanges(keep, true)...)
	fmt.Fprintf(&b, "$others = %s\n", psList(others))
	// ICMPv6 additionally keeps link-local and multicast, for neighbour
	// discovery.
	nd6 := append(slices.Clone(keep), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"))
	fmt.Fprintf(&b, "$others6 = %s\n", psList(complementRanges(nd6, true)))
	// DHCP's ports stay out of the UDP blocks: the server's address is not
	// known in advance, and a lease renewal goes to it directly.
	fmt.Fprintf(&b, "$udpRemote = %s\n$udpLocal = %s\n", psList(complementPorts([]uint16{67, 547})), psList(complementPorts([]uint16{68, 546})))
	rule("block TCP out", "Direction='Outbound'", "Action='Block'", "Protocol='TCP'", "RemoteAddress=$others")
	rule("block TCP in", "Direction='Inbound'", "Action='Block'", "Protocol='TCP'", "RemoteAddress=$others")
	rule("block UDP out", "Direction='Outbound'", "Action='Block'", "Protocol='UDP'", "RemoteAddress=$others", "RemotePort=$udpRemote")
	rule("block UDP in", "Direction='Inbound'", "Action='Block'", "Protocol='UDP'", "RemoteAddress=$others", "LocalPort=$udpLocal")
	rule("block ICMPv4 out", "Direction='Outbound'", "Action='Block'", "Protocol='ICMPv4'", "RemoteAddress=$others")
	rule("block ICMPv4 in", "Direction='Inbound'", "Action='Block'", "Protocol='ICMPv4'", "RemoteAddress=$others")
	rule("block ICMPv6 out", "Direction='Outbound'", "Action='Block'", "Protocol='ICMPv6'", "RemoteAddress=$others6")
	rule("block ICMPv6 in", "Direction='Inbound'", "Action='Block'", "Protocol='ICMPv6'", "RemoteAddress=$others6")
	b.WriteString("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block\n")
	b.WriteString(`foreach ($x in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
  if ("$($x.Enabled)" -ne 'True') { throw "the $($x.Name) firewall profile stays disabled (Group Policy?), so a quarantine cannot be applied here" }
}
`)
	return b.String()
}

// windowsQuarantineReleaseScript removes the group's rules and puts the
// saved profile settings back. Without saved settings (they were never
// read, or the store lost them) only the rules are removed: guessing at
// defaults would be changing somebody else's policy.
func windowsQuarantineReleaseScript(saved []winProfile) (string, error) {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	fmt.Fprintf(&b, "Get-NetFirewallRule -Group %s -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n", psQuote(quarantineWinGroup))
	for _, p := range saved {
		if err := validWinProfile(p); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "Set-NetFirewallProfile -Profile %s -Enabled %s -DefaultInboundAction %s -DefaultOutboundAction %s\n",
			p.Name, p.Enabled, p.DefaultInboundAction, p.DefaultOutboundAction)
	}
	return b.String(), nil
}
