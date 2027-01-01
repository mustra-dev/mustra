package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The first scan after a start met a database or a vulnerability source that
// was away for a minute, and the next one was six hours later.
func TestAFailedVulnerabilityScanIsRepeatedSoon(t *testing.T) {
	f := newMCPFixture(t)
	old := vulnScanRetry
	vulnScanRetry = 10 * time.Millisecond
	defer func() { vulnScanRetry = old }()
	log := &lockedBuffer{}
	tried := make(chan struct{})
	close(tried)
	s := &Server{logger: slog.New(slog.NewTextHandler(log, nil)), store: f.st, debsecTried: tried, vulnKick: make(chan struct{}, 1)}
	f.st.Close() // every read fails from here on

	ctx, stop := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.vulnScanLoop(ctx) }()
	failures := func() int { return strings.Count(log.String(), "vuln scan failed") }
	for end := time.Now().Add(3 * time.Second); failures() < 3 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	<-done
	if n := failures(); n < 3 {
		t.Errorf("%d scans tried, want another one soon after each that failed", n)
	}
}
