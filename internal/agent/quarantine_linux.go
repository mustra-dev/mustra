//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

// Linux: an nftables table of mustra's own, or, where nft is not
// installed, iptables chains of mustra's own jumped to first from INPUT,
// OUTPUT and FORWARD. Neither survives a restart; the agent re-applies.

func platformQuarantineBackend(pref, _ string) (quarantineBackend, error) {
	// Without root nothing can be applied, and an apply that fails at its
	// first command would then fail to roll back too, which reads as "may
	// still be isolated" for a machine that never was. Refuse up front so
	// the endpoint is plainly reported as not quarantined.
	if os.Geteuid() != 0 {
		return nil, errors.New("the agent is not running as root, so it cannot change the firewall")
	}
	hasNft := func() bool { _, err := exec.LookPath("nft"); return err == nil }
	hasIPT := func() bool { _, err := exec.LookPath("iptables-restore"); return err == nil }
	switch pref {
	case "nftables":
		if !hasNft() {
			return nil, errors.New("the quarantine was applied with nft, which is no longer installed")
		}
		return nftQuarantine{}, nil
	case "iptables":
		if !hasIPT() {
			return nil, errors.New("the quarantine was applied with iptables, which is no longer installed")
		}
		return iptQuarantine{}, nil
	}
	if hasNft() {
		return nftQuarantine{}, nil
	}
	if hasIPT() {
		return iptQuarantine{}, nil
	}
	return nil, errors.New("neither nft nor iptables-restore is installed, so this endpoint cannot be quarantined")
}

type nftQuarantine struct{}

func (nftQuarantine) Name() string { return "nftables" }

func (nftQuarantine) Apply(ctx context.Context, p quarantinePlan, _ *quarantineSaved, persist func() error) error {
	if err := persist(); err != nil {
		return err
	}
	_, err := runQuarantineCmd(ctx, nftQuarantineScript(p), "nft", "-f", "-")
	return err
}

func (nftQuarantine) Release(ctx context.Context, _ quarantineSaved) error {
	_, err := runQuarantineCmd(ctx, nftQuarantineReleaseScript(), "nft", "-f", "-")
	return err
}

func (nftQuarantine) Resolvers(context.Context) []netip.Addr { return linuxResolvers() }

func (nftQuarantine) Present(ctx context.Context) bool {
	_, err := runQuarantineCmd(ctx, "", "nft", "list", "table", "inet", quarantineNftTable)
	return err == nil
}

type iptQuarantine struct{}

func (iptQuarantine) Name() string { return "iptables" }

// ipv6Enabled is whether the kernel has IPv6 addresses at all; without
// ip6tables such a host could not be isolated over IPv6.
func ipv6Enabled() bool {
	b, err := os.ReadFile("/proc/net/if_inet6")
	return err == nil && strings.TrimSpace(string(b)) != ""
}

func (q iptQuarantine) Apply(ctx context.Context, p quarantinePlan, saved *quarantineSaved, persist func() error) error {
	_, v6err := exec.LookPath("ip6tables-restore")
	if v6err != nil && ipv6Enabled() {
		return errors.New("ip6tables-restore is not installed, so IPv6 traffic could not be blocked")
	}
	if err := persist(); err != nil {
		return err
	}
	if err := q.restore(ctx, p, false); err != nil {
		return err
	}
	if v6err == nil {
		// A kernel without IPv6 has no table for it, and no traffic either.
		if err := q.restore(ctx, p, true); err != nil && ipv6Enabled() {
			return err
		}
	}
	return nil
}

// restore replaces the rules of one family, counting the jumps from before
// first. Should another program change them in between, it fails and the old
// rules stay.
func (iptQuarantine) restore(ctx context.Context, p quarantinePlan, v6 bool) error {
	bin := "iptables"
	if v6 {
		bin = "ip6tables"
	}
	jumps := make([]int, len(iptablesQuarantineJumps))
	for i, j := range iptablesQuarantineJumps {
		rules, err := runQuarantineCmd(ctx, "", bin, "-w", "-t", "filter", "-S", j[0])
		if err != nil {
			return err
		}
		for _, l := range strings.Split(rules, "\n") {
			if strings.TrimSpace(l) == "-A "+j[0]+" -j "+j[1] {
				jumps[i]++
			}
		}
	}
	rules := iptablesQuarantineRestore(p, v6, jumps)
	// Other programs hold the lock for a moment. Before 1.6.2 there was no
	// option to wait for it.
	out, err := runQuarantineCmd(ctx, rules, bin+"-restore", "-w", "20", "--noflush")
	if err != nil && (strings.Contains(out, "invalid option") || strings.Contains(out, "unrecognized option")) {
		_, err = runQuarantineCmd(ctx, rules, bin+"-restore", "--noflush")
	}
	return err
}

func (iptQuarantine) Release(ctx context.Context, _ quarantineSaved) error {
	var errs []error
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		for _, j := range iptablesQuarantineJumps {
			// -D removes one jump per call; a bounded loop removes any
			// duplicates an interrupted apply left.
			for i := 0; i < 16; i++ {
				if _, err := runQuarantineCmd(ctx, "", bin, "-w", "-t", "filter", "-D", j[0], "-j", j[1]); err != nil {
					break
				}
			}
		}
		for _, argv := range iptablesQuarantineCleanup(bin) {
			_, _ = runQuarantineCmd(ctx, "", argv[0], argv[1:]...)
		}
		// Whatever is left is a failure worth reporting: a chain still
		// referenced, or one that would not delete.
		for _, j := range iptablesQuarantineJumps {
			if _, err := runQuarantineCmd(ctx, "", bin, "-w", "-t", "filter", "-S", j[1]); err == nil {
				errs = append(errs, fmt.Errorf("%s chain %s is still present", bin, j[1]))
			}
		}
	}
	return errors.Join(errs...)
}

func (iptQuarantine) Resolvers(context.Context) []netip.Addr { return linuxResolvers() }

// Present checks that every jump comes first and every chain ends in its
// drop: an emptied chain with its jump still in place isolates nothing, nor
// does one behind a rule that accepts, which is where a firewall that is
// started later leaves it.
func (iptQuarantine) Present(ctx context.Context) bool {
	bins := []string{"iptables"}
	if ipv6Enabled() {
		bins = append(bins, "ip6tables")
	}
	for _, bin := range bins {
		for _, j := range iptablesQuarantineJumps {
			first, err := runQuarantineCmd(ctx, "", bin, "-w", "-t", "filter", "-S", j[0], "1")
			if err != nil || first != "-A "+j[0]+" -j "+j[1] {
				return false
			}
			if _, err := runQuarantineCmd(ctx, "", bin, "-w", "-t", "filter", "-C", j[1], "-j", "DROP"); err != nil {
				return false
			}
		}
	}
	return true
}

// linuxResolvers reads resolv.conf and, when systemd-resolved's stub is in
// front, the upstream servers it forwards to.
func linuxResolvers() []netip.Addr {
	var out []netip.Addr
	for _, f := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		if b, err := os.ReadFile(f); err == nil {
			out = append(out, parseResolvConf(string(b))...)
		}
	}
	return out
}
