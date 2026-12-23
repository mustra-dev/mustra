//go:build darwin

package agent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
)

// macOS: a pf anchor of mustra's own (quarantinePFAnchor), enabled with a
// reference token so release returns pf to whatever state it was in.

func platformQuarantineBackend(_, _ string) (quarantineBackend, error) {
	// As on Linux: pfctl needs root, and refusing up front reports the
	// endpoint as not quarantined rather than possibly isolated.
	if os.Geteuid() != 0 {
		return nil, errors.New("the agent is not running as root, so it cannot change the firewall")
	}
	return pfQuarantine{}, nil
}

type pfQuarantine struct{}

func (pfQuarantine) Name() string { return "pf" }

func (pfQuarantine) Apply(ctx context.Context, p quarantinePlan, saved *quarantineSaved, persist func() error) error {
	// The anchor is only consulted if the main ruleset reaches it; a
	// customised /etc/pf.conf may not, and then loading it would report a
	// quarantine that blocks nothing.
	rules, err := runQuarantineCmd(ctx, "", "pfctl", "-s", "rules")
	if err != nil {
		return err
	}
	if !strings.Contains(rules, `anchor "com.apple/*"`) {
		return errors.New(`the loaded pf ruleset does not include anchor "com.apple/*", so the quarantine's anchor would never be evaluated`)
	}
	if saved.PFToken == "" {
		out, err := runQuarantineCmd(ctx, "", "pfctl", "-E")
		if err != nil {
			return err
		}
		tok, err := pfEnableToken(out)
		if err != nil {
			return err
		}
		saved.PFToken = tok
	}
	if err := persist(); err != nil {
		return err
	}
	if _, err := runQuarantineCmd(ctx, pfQuarantineRules(p), "pfctl", "-a", quarantinePFAnchor, "-f", "-"); err != nil {
		return err
	}
	// States outlive rule changes in pf: without this, every connection
	// open before the quarantine would carry on.
	_, err = runQuarantineCmd(ctx, "", "pfctl", "-F", "states")
	return err
}

func (pfQuarantine) Release(ctx context.Context, saved quarantineSaved) error {
	if _, err := runQuarantineCmd(ctx, "", "pfctl", "-a", quarantinePFAnchor, "-F", "all"); err != nil {
		return err
	}
	if saved.PFToken != "" {
		// A token from before a restart is no longer known to pf; that is
		// not a failure, there is nothing to release.
		_, _ = runQuarantineCmd(ctx, "", "pfctl", "-X", saved.PFToken)
	}
	return nil
}

func (pfQuarantine) Present(ctx context.Context) bool {
	out, err := runQuarantineCmd(ctx, "", "pfctl", "-a", quarantinePFAnchor, "-s", "rules")
	if err != nil {
		return true // the check itself failed: unknown, not missing
	}
	return strings.Contains(out, "block drop quick all")
}

func (pfQuarantine) Resolvers(ctx context.Context) []netip.Addr {
	out, err := runQuarantineCmd(ctx, "", "scutil", "--dns")
	if err == nil {
		if r := parseScutilDNS(out); len(r) > 0 {
			return r
		}
	}
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return parseResolvConf(string(b))
}
