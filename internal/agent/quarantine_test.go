package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// fakeQuarantine records what the agent asked of the firewall.
type fakeQuarantine struct {
	mu         sync.Mutex
	calls      []string
	applyErr   error
	releaseErr error
	tokenSeen  []string
	note       string
	missing    bool // the rules were removed behind the agent's back
}

func (f *fakeQuarantine) Name() string { return "fake" }

func (f *fakeQuarantine) Apply(_ context.Context, _ quarantinePlan, saved *quarantineSaved, persist func() error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	saved.Note = f.note
	f.tokenSeen = append(f.tokenSeen, saved.PFToken)
	if saved.PFToken == "" {
		saved.PFToken = "42"
	}
	if err := persist(); err != nil {
		return err
	}
	f.calls = append(f.calls, "apply")
	return f.applyErr
}

func (f *fakeQuarantine) Release(context.Context, quarantineSaved) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "release")
	return f.releaseErr
}

func (f *fakeQuarantine) Present(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.missing
}

func (f *fakeQuarantine) Resolvers(context.Context) []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("192.0.2.53")}
}

func (f *fakeQuarantine) log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, ",")
}

type quarantineRig struct {
	a       *Agent
	fw      *fakeQuarantine
	mu      sync.Mutex
	reports []proto.AgentActionResult
	probe   error
}

func newQuarantineRig(t *testing.T) *quarantineRig {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	r := &quarantineRig{fw: &fakeQuarantine{}}
	r.a = &Agent{store: st, logger: slog.New(slog.DiscardHandler)}
	r.a.qhooks = quarantineHooks{
		backend: func(string) (quarantineBackend, error) { return r.fw, nil },
		brokers: func(context.Context) ([]netip.AddrPort, error) {
			return []netip.AddrPort{netip.MustParseAddrPort("203.0.113.10:4222")}, nil
		},
		probe: func(context.Context, quarantinePlan) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.probe
		},
		report: func(_ context.Context, res proto.AgentActionResult) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.reports = append(r.reports, res)
		},
		window: 50 * time.Millisecond,
	}
	return r
}

// run sends a command and waits for its outcome.
func (r *quarantineRig) run(t *testing.T, cmd proto.AgentCommand) (proto.AgentCommandResult, *proto.AgentActionResult) {
	t.Helper()
	r.mu.Lock()
	before := len(r.reports)
	r.mu.Unlock()
	var res proto.AgentCommandResult
	switch cmd.Cmd {
	case proto.CmdQuarantine:
		res = r.a.startQuarantine(context.Background(), cmd)
	default:
		res = r.a.startQuarantineRelease(context.Background(), cmd)
	}
	if !res.OK {
		return res, nil
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		if len(r.reports) > before {
			out := r.reports[len(r.reports)-1]
			r.mu.Unlock()
			// The worker releases the lock after reporting.
			r.a.quarantineMu.Lock()
			r.a.quarantineMu.Unlock()
			return res, &out
		}
		r.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no outcome reported")
	return res, nil
}

func quarantineCmd(allow ...proto.QuarantineAllow) proto.AgentCommand {
	return proto.AgentCommand{Cmd: proto.CmdQuarantine, RunID: "run-1", ActionID: "act-1", Quarantine: &proto.QuarantineSpec{Allow: allow}}
}

func TestQuarantineApplyVerifyAndRelease(t *testing.T) {
	r := newQuarantineRig(t)
	reply, out := r.run(t, quarantineCmd(proto.QuarantineAllow{CIDR: "198.51.100.0/24", Port: 22}))
	if !reply.OK || out == nil {
		t.Fatalf("reply %+v", reply)
	}
	if !out.OK || out.Kind != proto.KindQuarantine || out.RunID != "run-1" || out.ActionID != "act-1" ||
		out.Quarantine == nil || !out.Quarantine.Active || out.Quarantine.Op != "apply" {
		t.Fatalf("outcome %+v / %+v", out, out.Quarantine)
	}
	if !strings.Contains(strings.Join(out.Quarantine.Kept, ";"), "broker 203.0.113.10:4222") {
		t.Errorf("kept %v", out.Quarantine.Kept)
	}
	st, _ := r.a.store.loadQuarantine()
	if st == nil || st.Pending || st.Saved.PFToken != "42" || len(st.Spec.Allow) != 1 || st.Brokers[0] != "203.0.113.10:4222" {
		t.Fatalf("stored state %+v", st)
	}

	_, out = r.run(t, proto.AgentCommand{Cmd: proto.CmdQuarantineRelease, RunID: "run-2", ActionID: "act-2"})
	if !out.OK || out.Quarantine.Active || out.Quarantine.Op != "release" || out.ActionID != "act-2" {
		t.Fatalf("release outcome %+v / %+v", out, out.Quarantine)
	}
	if st, _ := r.a.store.loadQuarantine(); st != nil {
		t.Errorf("state survived release: %+v", st)
	}
	if got := r.fw.log(); got != "apply,release" {
		t.Errorf("firewall calls %s", got)
	}
}

func TestQuarantineRollsBackWhenTheBrokerIsLost(t *testing.T) {
	r := newQuarantineRig(t)
	r.probe = errors.New("connection refused")
	_, out := r.run(t, quarantineCmd())
	if out.OK || out.Quarantine.Active || !out.Quarantine.RolledBack || !strings.Contains(out.Detail, "rolled back") {
		t.Fatalf("outcome %+v / %+v", out, out.Quarantine)
	}
	if got := r.fw.log(); got != "apply,release" {
		t.Errorf("firewall calls %s, want the apply undone", got)
	}
	if st, _ := r.a.store.loadQuarantine(); st != nil {
		t.Errorf("a rolled-back quarantine is still recorded: %+v", st)
	}

	// A rollback that fails leaves the record pending, so the next start
	// tries again, and says the endpoint may still be isolated.
	r.fw.releaseErr = errors.New("nft: busy")
	_, out = r.run(t, quarantineCmd())
	if out.OK || !out.Quarantine.Active || !strings.Contains(out.Detail, "rollback failed") {
		t.Fatalf("outcome %+v / %+v", out, out.Quarantine)
	}
	if st, _ := r.a.store.loadQuarantine(); st == nil || !st.Pending {
		t.Errorf("state after a failed rollback %+v", st)
	}
}

func TestQuarantineApplyErrorRemovesPartialRules(t *testing.T) {
	r := newQuarantineRig(t)
	r.fw.applyErr = errors.New("nft: syntax error")
	_, out := r.run(t, quarantineCmd())
	if out.OK || out.Quarantine.Active || !strings.Contains(out.Detail, "syntax error") {
		t.Fatalf("outcome %+v", out)
	}
	if got := r.fw.log(); got != "apply,release" {
		t.Errorf("firewall calls %s", got)
	}
}

func TestQuarantineRefusals(t *testing.T) {
	r := newQuarantineRig(t)
	if res := r.a.startQuarantine(context.Background(), quarantineCmd(proto.QuarantineAllow{CIDR: "0.0.0.0/0"})); res.OK {
		t.Error("a match-everything exception was accepted")
	}
	// No broker address: refused before anything changes.
	r.a.qhooks.brokers = func(context.Context) ([]netip.AddrPort, error) { return nil, errors.New("no such host") }
	_, out := r.run(t, quarantineCmd())
	if out.OK || !strings.Contains(out.Detail, "could not resolve") || r.fw.log() != "" {
		t.Fatalf("outcome %+v, calls %q", out, r.fw.log())
	}
	// Unsupported platform: an explicit, recognisable refusal.
	r.a.qhooks.backend = func(string) (quarantineBackend, error) { return nil, errQuarantineUnsupported }
	res := r.a.startQuarantine(context.Background(), quarantineCmd())
	if res.OK || !strings.HasPrefix(res.Error, proto.QuarantineUnsupported) {
		t.Errorf("unsupported reply %+v", res)
	}
	// One change at a time.
	r.a.qhooks.backend = func(string) (quarantineBackend, error) { return r.fw, nil }
	r.a.quarantineMu.Lock()
	res = r.a.startQuarantine(context.Background(), quarantineCmd())
	r.a.quarantineMu.Unlock()
	if res.OK || !strings.Contains(res.Error, "in progress") {
		t.Errorf("concurrent change reply %+v", res)
	}
}

func TestQuarantineResumesAtStart(t *testing.T) {
	r := newQuarantineRig(t)
	if _, out := r.run(t, quarantineCmd()); !out.OK {
		t.Fatal(out.Detail)
	}
	// A restart: pf's token is gone, the rules must come back, and the
	// outcome is held until the publisher exists.
	r.a.resumeQuarantine(context.Background())
	if got := r.fw.log(); got != "apply,apply" {
		t.Errorf("firewall calls %s", got)
	}
	if r.fw.tokenSeen[1] != "" {
		t.Errorf("the re-apply reused pf token %q from before the restart", r.fw.tokenSeen[1])
	}
	r.a.flushQuarantineBootReport(context.Background())
	out := r.reports[len(r.reports)-1]
	if !out.OK || out.Quarantine.Op != "reapply" || !out.Quarantine.Active || out.ActionID != "act-1" {
		t.Errorf("boot report %+v / %+v", out, out.Quarantine)
	}

	// The broker cannot be resolved at boot: the addresses last applied
	// stand in rather than the quarantine being dropped.
	r.a.qhooks.brokers = func(context.Context) ([]netip.AddrPort, error) { return nil, errors.New("dns down") }
	r.a.resumeQuarantine(context.Background())
	r.a.flushQuarantineBootReport(context.Background())
	if out := r.reports[len(r.reports)-1]; !out.OK {
		t.Errorf("re-apply without DNS failed: %s", out.Detail)
	}
}

func TestQuarantineNeverVerifiedIsRemovedAtStart(t *testing.T) {
	r := newQuarantineRig(t)
	if err := r.a.store.saveQuarantine(quarantineState{Pending: true, RunID: "run-9", ActionID: "act-9", Saved: quarantineSaved{Backend: "fake"}}); err != nil {
		t.Fatal(err)
	}
	r.a.resumeQuarantine(context.Background())
	if got := r.fw.log(); got != "release" {
		t.Errorf("firewall calls %s, want only a release", got)
	}
	if st, _ := r.a.store.loadQuarantine(); st != nil {
		t.Errorf("state %+v", st)
	}
	r.a.flushQuarantineBootReport(context.Background())
	out := r.reports[0]
	if out.OK || out.Quarantine.Active || !out.Quarantine.RolledBack || out.ActionID != "act-9" {
		t.Errorf("boot report %+v / %+v", out, out.Quarantine)
	}
}

func TestQuarantineRefreshFollowsTheBroker(t *testing.T) {
	r := newQuarantineRig(t)
	if _, out := r.run(t, quarantineCmd()); !out.OK {
		t.Fatal(out.Detail)
	}
	r.a.refreshQuarantine(context.Background())
	if got := r.fw.log(); got != "apply" {
		t.Errorf("an unchanged plan was re-applied: %s", got)
	}
	r.a.qhooks.brokers = func(context.Context) ([]netip.AddrPort, error) {
		return []netip.AddrPort{netip.MustParseAddrPort("203.0.113.11:4222")}, nil
	}
	r.a.refreshQuarantine(context.Background())
	if got := r.fw.log(); got != "apply,apply" {
		t.Errorf("a moved broker was not followed: %s", got)
	}
	if st, _ := r.a.store.loadQuarantine(); st.Brokers[0] != "203.0.113.11:4222" {
		t.Errorf("stored brokers %v", st.Brokers)
	}

	// Rules deleted behind the agent's back are put back, and the console
	// is told.
	r.fw.missing = true
	r.a.refreshQuarantine(context.Background())
	if got := r.fw.log(); got != "apply,apply,apply" {
		t.Errorf("removed rules were not re-applied: %s", got)
	}
	out := r.reports[len(r.reports)-1]
	if !out.OK || out.Quarantine.Op != "reapply" || !out.Quarantine.Active || !strings.Contains(out.Detail, "removed or overridden outside mustra") {
		t.Errorf("tamper report %+v / %+v", out, out.Quarantine)
	}
	r.fw.applyErr = errors.New("nft: gone")
	r.a.refreshQuarantine(context.Background())
	if out := r.reports[len(r.reports)-1]; out.OK || out.Quarantine.Active {
		t.Errorf("a failed re-apply of removed rules reported %+v / %+v", out, out.Quarantine)
	}
}

// The rules are the firewall's: an uninstaller that only removed the agent
// left the machine cut off with nothing to release it.
func TestUninstallLiftsAQuarantine(t *testing.T) {
	dir := t.TempDir()
	fw := &fakeQuarantine{}
	lift := func() (bool, error) {
		return releaseForUninstall(dir, func(pref, _ string) (quarantineBackend, error) {
			if pref != "fake" {
				t.Errorf("asked for backend %q", pref)
			}
			return fw, nil
		})
	}
	if released, err := lift(); released || err != nil {
		t.Fatalf("with no agent data: released %v, %v", released, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Error("an identity database was created while uninstalling")
	}
	save := func() {
		t.Helper()
		st, err := OpenStore(filepath.Join(dir, "mustra-agent.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if err := st.saveQuarantine(quarantineState{Saved: quarantineSaved{Backend: "fake"}}); err != nil {
			t.Fatal(err)
		}
	}
	save()
	fw.releaseErr = errors.New("the firewall is busy")
	if released, err := lift(); released || err == nil {
		t.Fatalf("a failed release answered %v, %v", released, err)
	}
	fw.releaseErr = nil
	if released, err := lift(); !released || err != nil {
		t.Fatalf("released %v, %v", released, err)
	}
	if released, err := lift(); released || err != nil || fw.log() != "release,release" {
		t.Fatalf("again: released %v, %v, calls %s", released, err, fw.log())
	}
}

// A damaged database never becomes readable, so it must not keep the agent
// installed for good.
func TestUninstallGoesOnWithADamagedDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mustra-agent.db"), []byte(strings.Repeat("damaged ", 4096)), 0o600); err != nil {
		t.Fatal(err)
	}
	released, warning, err := ReleaseQuarantineForUninstall(dir)
	if released || warning == "" || err != nil {
		t.Fatalf("released %v, warning %q, %v", released, warning, err)
	}
}
