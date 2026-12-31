package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// busyUpdateFixture is an agent that installs updates by restarting, with a
// download that waits for gate.
func busyUpdateFixture(t *testing.T, gate <-chan struct{}) (a *Agent, update func() (string, error), staged string) {
	t.Helper()
	t.Setenv("MUSTRA_UPDATE_BY_RESTART", "1")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	build := []byte("the signed build")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-gate
		_, _ = w.Write(build)
	}))
	t.Cleanup(srv.Close)
	exe := filepath.Join(t.TempDir(), "mustra-agent")
	if err := os.WriteFile(exe, []byte("the installed build"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldExit, oldExe := exitForUpdate, updateExecutable
	t.Cleanup(func() { exitForUpdate, updateExecutable = oldExit, oldExe })
	exitForUpdate = func() {}
	updateExecutable = func() (string, error) { return exe, nil }
	a = testUpdateAgent(t, pub)
	offer := signedOffer(t, priv, build, "0.90.1", srv.URL)
	return a, func() (string, error) { return a.startVerifiedUpdate(context.Background(), offer) }, exe + verifiedSuffix
}

// The console gives up after 30 seconds. A download over a slow link takes
// longer, so the endpoint answers first and carries on.
func TestAnUpdateOverASlowLinkIsAnsweredInTime(t *testing.T) {
	old := updateReplyWait
	updateReplyWait = 50 * time.Millisecond
	t.Cleanup(func() { updateReplyWait = old })
	gate := make(chan struct{})
	_, update, staged := busyUpdateFixture(t, gate)

	type answer struct {
		msg string
		err error
	}
	got := make(chan answer, 1)
	go func() { m, err := update(); got <- answer{m, err} }()
	select {
	case a := <-got:
		if a.err != nil || !strings.Contains(a.msg, "still downloading") {
			t.Errorf("answered %q, %v", a.msg, a.err)
		}
	case <-time.After(5 * time.Second):
		t.Error("no answer while the download is running")
	}
	// The first still holds its place: a second one would stage over it.
	if _, err := update(); err == nil || !strings.Contains(err.Error(), "already being staged") {
		t.Errorf("a second update while the first downloads: %v", err)
	}
	close(gate)
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(staged); err == nil {
			// Finished, so the next test starts with the lock free.
			stagingUpdate.Lock()
			stagingUpdate.Unlock() //nolint:staticcheck // only waiting for it
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the update was not installed once it had downloaded")
}

// An update restarts the agent, and that ends a package manager it started.
func TestAnUpdateDoesNotInterruptAnInstallation(t *testing.T) {
	gate := make(chan struct{})
	close(gate)
	a, update, staged := busyUpdateFixture(t, gate)
	refused := func(what string) {
		t.Helper()
		if _, err := update(); err == nil || !strings.Contains(err.Error(), "being installed") {
			t.Errorf("an update during %s: %v", what, err)
		}
		if _, err := os.Stat(staged); err == nil {
			t.Errorf("an update during %s was staged", what)
		}
	}
	a.patchJobs.Add(1)
	refused("a patch job")
	a.patchJobs.Add(-1)
	a.softwareMu.Lock()
	refused("a deployment")
	a.softwareMu.Unlock()
	if _, err := update(); err != nil {
		t.Errorf("an update with nothing running: %v", err)
	}
}

func TestAnInstallationThatStartsDuringTheDownloadIsNotInterrupted(t *testing.T) {
	gate := make(chan struct{})
	a, update, staged := busyUpdateFixture(t, gate)
	time.AfterFunc(100*time.Millisecond, func() { a.patchJobs.Add(1); close(gate) })
	if _, err := update(); err == nil || !strings.Contains(err.Error(), "being installed") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(staged); err == nil {
		t.Error("staged during a patch job")
	}
}
