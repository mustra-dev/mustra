//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Windows: Windows Firewall rules in the "Mustra Quarantine" group, and
// every profile enabled with both defaults set to block. The profiles'
// previous settings are saved first and restored on release. These rules
// persist across a restart; the agent re-applies them anyway, with the
// broker's current addresses.

func platformQuarantineBackend(_, dataDir string) (quarantineBackend, error) {
	return winQuarantine{dir: dataDir}, nil
}

type winQuarantine struct{ dir string }

func (winQuarantine) Name() string { return "windows-firewall" }

// ps runs a script from a file in the agent's own data directory: a
// quarantine script can exceed the command line's limit, and PowerShell
// reading a script from stdin mis-parses multi-line blocks.
func (q winQuarantine) ps(ctx context.Context, script string) (string, error) {
	dir := q.dir
	if dir == "" {
		dir = os.TempDir()
	}
	f, err := os.CreateTemp(dir, "quarantine-*.ps1")
	if err != nil {
		return "", err
	}
	name := f.Name()
	defer os.Remove(name)
	// A byte-order mark, so PowerShell 5 reads the file as UTF-8.
	if _, err := f.WriteString("\ufeff" + script); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return runQuarantineCmd(ctx, "", powershellPath(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Clean(name))
}

func (q winQuarantine) Apply(ctx context.Context, p quarantinePlan, saved *quarantineSaved, persist func() error) error {
	state, serr := q.state(ctx)
	if serr != nil {
		saved.Note = winPolicyUnread(serr.Error())
	} else {
		note, err := state.check()
		if err != nil {
			return err
		}
		saved.Note = note
	}
	if len(saved.WinProfiles) == 0 {
		out, err := q.ps(ctx, winProfileReadScript)
		if err != nil {
			return fmt.Errorf("reading the firewall profiles: %w", err)
		}
		profiles, err := parseWinProfiles(out)
		if err != nil {
			return err
		}
		saved.WinProfiles = profiles
	}
	if err := persist(); err != nil {
		return err
	}
	_, err := q.ps(ctx, windowsQuarantineApplyScript(p, state.inUse()))
	return err
}

func (q winQuarantine) Release(ctx context.Context, saved quarantineSaved) error {
	script, err := windowsQuarantineReleaseScript(saved.WinProfiles)
	if err != nil {
		return err
	}
	_, err = q.ps(ctx, script)
	return err
}

// state reads the firewall's profiles, rules and policy.
func (q winQuarantine) state(ctx context.Context) (winFirewallState, error) {
	out, err := q.ps(ctx, winFirewallStateScript)
	if err != nil {
		return winFirewallState{}, err
	}
	return parseWinFirewallState(out)
}

// Present checks the group's rules are there and take effect, and the
// profiles in use still block by default; an administrator on the machine or
// a policy that arrived since can undo either.
func (q winQuarantine) Present(ctx context.Context) bool {
	s, err := q.state(ctx)
	if err != nil {
		return true // the check itself failed: unknown, not missing
	}
	return s.present()
}

func (q winQuarantine) Resolvers(ctx context.Context) []netip.Addr {
	out, err := q.ps(ctx, winResolverScript)
	if err != nil {
		return nil
	}
	return parseAddrs(strings.Fields(out))
}

// parseWinProfiles reads winProfileReadScript's JSON (an array, or a lone
// object when PowerShell unrolls a single element) and validates it.
func parseWinProfiles(out string) ([]winProfile, error) {
	out = strings.TrimSpace(out)
	var list []winProfile
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		var one winProfile
		if err2 := json.Unmarshal([]byte(out), &one); err2 != nil {
			return nil, fmt.Errorf("reading the firewall profiles: %w", err)
		}
		list = []winProfile{one}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("no firewall profiles were reported")
	}
	for _, p := range list {
		if err := validWinProfile(p); err != nil {
			return nil, err
		}
	}
	return list, nil
}
