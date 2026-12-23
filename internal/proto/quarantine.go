package proto

import (
	"fmt"
	"net/netip"
	"strings"
)

// QuarantineMaxAllow bounds the operator's exceptions. A quarantine with
// hundreds of holes is not one, and every entry becomes several rules.
const QuarantineMaxAllow = 32

// NormalizeQuarantineAllow validates the operator's exceptions and returns
// them in canonical form: CIDR as a masked prefix ("192.0.2.7/32"),
// protocol lower-case, "any" as "". Both the server (before anything is
// sent) and the agent (before anything is applied) call it. A malformed
// entry refuses the whole list: silently dropping one would leave the
// operator believing something is reachable that is not.
func NormalizeQuarantineAllow(in []QuarantineAllow) ([]QuarantineAllow, error) {
	if len(in) > QuarantineMaxAllow {
		return nil, fmt.Errorf("at most %d exceptions are allowed, got %d", QuarantineMaxAllow, len(in))
	}
	out := make([]QuarantineAllow, 0, len(in))
	for _, a := range in {
		n, err := normalizeAllow(a)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func normalizeAllow(a QuarantineAllow) (QuarantineAllow, error) {
	s := strings.TrimSpace(a.CIDR)
	bad := fmt.Errorf("exception %q is not an IP address or network", a.CIDR)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return QuarantineAllow{}, bad
		}
	} else {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return QuarantineAllow{}, bad
		}
		if addr.Zone() != "" {
			return QuarantineAllow{}, fmt.Errorf("exception %q has a zone, which firewall rules cannot match", a.CIDR)
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if !p.IsValid() {
		return QuarantineAllow{}, bad
	}
	p = p.Masked()
	// 0.0.0.0/0 or ::/0 is not an exception, it is turning the quarantine off.
	if p.Bits() == 0 {
		return QuarantineAllow{}, fmt.Errorf("exception %q would allow every address", a.CIDR)
	}
	if p.Addr().Is4In6() {
		return QuarantineAllow{}, fmt.Errorf("exception %q is an IPv4-mapped address; give it as IPv4", a.CIDR)
	}
	if a.Port < 0 || a.Port > 65535 {
		return QuarantineAllow{}, fmt.Errorf("exception %q has port %d, outside 1-65535", a.CIDR, a.Port)
	}
	proto := strings.ToLower(strings.TrimSpace(a.Protocol))
	switch proto {
	case "", "tcp", "udp":
	case "any":
		proto = ""
	default:
		return QuarantineAllow{}, fmt.Errorf("exception %q has protocol %q; use tcp, udp or leave it empty", a.CIDR, a.Protocol)
	}
	return QuarantineAllow{CIDR: p.String(), Port: a.Port, Protocol: proto}, nil
}
