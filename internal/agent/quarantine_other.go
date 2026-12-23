//go:build !linux && !darwin && !windows

package agent

// FreeBSD and anything else: no quarantine yet. pf there has no anchor the
// stock ruleset evaluates, and may not be loaded at all, so rather than
// rewrite the main ruleset the agent says plainly that it cannot isolate
// this endpoint; the console shows it as unsupported.

func platformQuarantineBackend(_, _ string) (quarantineBackend, error) {
	return nil, errQuarantineUnsupported
}
