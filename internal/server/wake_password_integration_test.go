package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// secureOnSent lists the SecureOn passwords in the wake commands since the
// last call, one per distinct value.
func (b *commandBroker) secureOnSent() map[string]bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]bool{}
	for id, cmds := range b.sent {
		for _, c := range cmds {
			if c.Wake == nil {
				continue
			}
			for _, t := range c.Wake.Targets {
				out[t.SecureOn] = true
			}
		}
		delete(b.sent, id)
	}
	return out
}

// A remembered SecureOn password is stored sealed, used when a wake brings
// none, overridden by one that is given, and gone once forgotten.
func TestRememberedWakePassword(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	who, _ := f.person(nil, auth.PermEndpointsWake, auth.PermFleetRead)
	asleep := f.ids[2]
	f.sleeping(asleep)
	call := func(s *Server, pattern string, body map[string]any) (int, string) {
		t.Helper()
		body["agent_ids"] = []string{asleep}
		raw, _ := json.Marshal(body)
		method, _, _ := strings.Cut(pattern, " ")
		rec := serveGated(s, pattern, method, "/", string(raw), who, nil)
		return rec.Code, rec.Body.String()
	}
	wake := func(body map[string]any, want string) {
		t.Helper()
		if code, msg := call(s, "POST /api/wake", body); code != http.StatusOK && code != http.StatusAccepted {
			t.Fatalf("wake %v: %d %s", body, code, msg)
		}
		if got := f.broker.secureOnSent(); len(got) != 1 || !got[want] {
			t.Fatalf("wake %v sent %v, want %q", body, got, want)
		}
	}
	saved := func() bool {
		t.Helper()
		_, raw := call(s, "POST /api/wake/preview", map[string]any{})
		var p wakePreviewResponse
		if err := json.Unmarshal([]byte(raw), &p); err != nil || len(p.Targets) != 1 || !p.CanRemember {
			t.Fatalf("preview: %v %s", err, raw)
		}
		return p.Targets[0].SecureOnSaved
	}

	const first, other = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"
	if code, _ := call(s, "POST /api/wake", map[string]any{"remember_secure_on": true}); code != http.StatusBadRequest {
		t.Fatalf("remembering nothing: %d", code)
	}
	noVault := f.server()
	noVault.vault = nil
	if code, _ := call(noVault, "POST /api/wake", map[string]any{"secure_on": first, "remember_secure_on": true}); code != http.StatusBadRequest {
		t.Fatalf("remembering without a key: %d", code)
	}
	if f.broker.secureOnSent(); saved() {
		t.Fatal("a refused request saved the password")
	}

	wake(map[string]any{"secure_on": first}, first)
	wake(map[string]any{}, "")
	wake(map[string]any{"secure_on": first, "remember_secure_on": true}, first)
	if !saved() {
		t.Fatal("the preview does not say it is saved")
	}
	db, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()
	var sealed string
	if err := db.QueryRow(ctx, `SELECT sealed FROM wake_passwords WHERE agent_id = $1`, asleep).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "vault:") || strings.Contains(sealed, first) {
		t.Fatalf("not sealed: %q", sealed)
	}
	s = f.server()
	wake(map[string]any{}, first)
	wake(map[string]any{"secure_on": other}, other)
	wake(map[string]any{}, first)

	rec := serveGated(s, "DELETE /api/agents/{id}/wake-password", "DELETE", "/", "", who, map[string]string{"id": asleep})
	if rec.Code != http.StatusNoContent || saved() {
		t.Fatalf("forget: %d, still saved: %v", rec.Code, saved())
	}
	wake(map[string]any{}, "")
}

// A software schedule for a package without a published version keeps to the
// endpoints' windows unless it was told to override them.
func TestSoftwareScheduleOverridesWindows(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	f.closedWindowFor("deploy", f.ids[0])
	for _, override := range []bool{false, true} {
		act, rec := f.saveAction(s, f.author, "POST", "", map[string]any{"name": idgen.New("windows-"), "package_id": f.commandPackage(), "operation": "install",
			"agent_ids": f.ids[:2], "kind": "daily", "time_of_day": "03:00", "enabled": true, "override_windows": override})
		if rec.Code != http.StatusOK || act.OverrideWindows != override {
			t.Fatalf("save: %d %s", rec.Code, rec.Body)
		}
		t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })
		sent := func(id string) int { f.broker.mu.Lock(); defer f.broker.mu.Unlock(); return len(f.broker.sent[id]) }
		before, other := sent(f.ids[0]), sent(f.ids[1])
		f.fireAction(s, act.ID)
		reaches(t, "the endpoint without a window gets the command", func() bool { return sent(f.ids[1]) > other })
		if override {
			reaches(t, "the closed one gets it too", func() bool { return sent(f.ids[0]) > before })
			continue
		}
		time.Sleep(300 * time.Millisecond)
		if sent(f.ids[0]) != before {
			t.Fatal("sent outside the window without an override")
		}
	}
}
