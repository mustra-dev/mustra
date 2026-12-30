package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/debsec"
)

// debianTracker is a Debian 12 host with one finding that Debian's tracker
// says needs nothing. The tracker answers once ready is closed, and fails
// while down is set. asked counts the scans that reached OSV.
type debianTracker struct {
	*mcpFixture
	agent string
	ready chan struct{}
	down  atomic.Bool
	asked atomic.Int64
}

func newDebianTracker(t *testing.T) *debianTracker {
	f := &debianTracker{mcpFixture: newMCPFixture(t), ready: make(chan struct{})}
	f.s.debsec = debsec.NewIndex()
	f.s.debsecTried = make(chan struct{})
	f.s.vulnKick = make(chan struct{}, 1)
	fakeOSV(t, map[string]fakeAdvisory{
		"DEBIAN-CVE-2026-7001": {"a flaw", nil, []fakeFix{{"Debian", "trackedsrc", "9"}}},
	}, "Debian:12")
	next := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "security-tracker.debian.org" {
			if strings.HasSuffix(r.URL.Path, "/querybatch") {
				f.asked.Add(1)
			}
			return next.RoundTrip(r)
		}
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-f.ready:
		}
		if f.down.Load() {
			return nil, errors.New("unreachable")
		}
		w := httptest.NewRecorder()
		_, _ = w.WriteString(`{"trackedsrc":{"CVE-2026-7001":{"releases":{"bookworm":{"status":"open","urgency":"unimportant"}}}}}`)
		return w.Result(), nil
	})
	t.Cleanup(func() { http.DefaultTransport = next })
	f.agent = f.linuxHost("debian", "12", proto.InstalledApp{Name: "tracked", Version: "1", Source: "trackedsrc", SourceVersion: "1"})
	return f
}

// verdict is why the host's finding was set aside, "open" when it was not,
// and "" while there is no finding.
func (f *debianTracker) verdict() string {
	f.t.Helper()
	rows, err := f.st.ListAllAgentVulnerabilities(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range rows {
		if r.AgentID == f.agent && r.Suppressed {
			return r.SuppressedReason
		} else if r.AgentID == f.agent {
			return "open"
		}
	}
	return ""
}

// The tracker is held in memory and takes a while to download, so the scan at
// startup used to grade every Debian finding without it, and announce them.
func TestFirstVulnScanWaitsForDebiansTracker(t *testing.T) {
	f := newDebianTracker(t)
	ctx, stop := context.WithCancel(f.ctx)
	done := make(chan struct{}, 2)
	go func() { f.s.debsecRefreshLoop(ctx); done <- struct{}{} }()
	go func() { f.s.vulnScanLoop(ctx); done <- struct{}{} }()
	defer func() { stop(); <-done; <-done }()
	time.Sleep(300 * time.Millisecond)
	if n := f.asked.Load(); n != 0 {
		t.Errorf("%d lookups before Debian's tracker had been read", n)
	}
	close(f.ready)
	deadline := time.Now().Add(20 * time.Second)
	for f.verdict() == "" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := f.verdict(); !strings.HasPrefix(got, "Debian: ") {
		t.Errorf("the first scan left the finding %q, want Debian's verdict", got)
	}
}

// A server that restarts while the tracker cannot be reached keeps what
// Debian said before, for the version it said it about.
func TestVulnScanKeepsDebiansVerdictsWithoutTheTracker(t *testing.T) {
	f := newDebianTracker(t)
	close(f.ready)
	scan := func() string {
		t.Helper()
		if err := f.s.runVulnScan(f.ctx); err != nil {
			t.Fatal(err)
		}
		return f.verdict()
	}
	if err := f.s.debsec.Refresh(f.ctx, nil); err != nil {
		t.Fatal(err)
	}
	before := scan()
	if !strings.HasPrefix(before, "Debian: ") {
		t.Fatalf("with the tracker: %q", before)
	}
	f.down.Store(true)
	f.s.debsec = debsec.NewIndex()
	for range 2 {
		if got := scan(); got != before {
			t.Errorf("without the tracker: %q, want %q kept", got, before)
		}
	}
	f.installed(f.agent, proto.InstalledApp{Name: "tracked", Version: "2", Source: "trackedsrc", SourceVersion: "2"})
	if got := scan(); got != "open" {
		t.Errorf("a version Debian was not asked about: %q, want open", got)
	}
}

// A tracker that could not be reached at startup is asked again soon, not a
// day later, and what it says is applied at once.
func TestDebiansTrackerIsRetriedAndAppliedWhenItArrives(t *testing.T) {
	f := newDebianTracker(t)
	old := debsecRetry
	debsecRetry = 20 * time.Millisecond
	f.down.Store(true)
	close(f.ready)
	ctx, stop := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() { f.s.debsecRefreshLoop(ctx); close(done) }()
	defer func() { stop(); <-done; debsecRetry = old }()
	<-f.s.debsecTried // the first scan is not held up by a tracker that is down
	select {
	case <-f.s.vulnKick:
		t.Fatal("a scan was asked for without the tracker")
	case <-time.After(100 * time.Millisecond):
	}
	f.down.Store(false)
	select {
	case <-f.s.vulnKick:
	case <-time.After(10 * time.Second):
		t.Fatal("no scan was asked for once the tracker had been read")
	}
}
