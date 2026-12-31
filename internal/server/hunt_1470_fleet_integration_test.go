package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// Fleet holds one update declaration for all runs. A run that ends removes
// it only when no later run put its own there; one that timed out says so.
func TestMacOSInstallsThatEnd(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	deleted := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "DELETE" {
			deleted++
			return
		}
		io.WriteString(w, `{"profiles":[{"profile_uuid":"p-1","identifier":"`+macOSDeclarationID+`"}]}`)
	}))
	t.Cleanup(srv.Close)
	token, err := s.sealSetting(settingFleetToken, "t")
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{settingFleetURL: srv.URL, settingFleetToken: token} {
		if err := f.st.SetSetting(ctx, k, v, "test"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), k, "", "test") })
	}
	mac := f.ids[0]
	host := idgen.New("mac-")
	f.exec(`UPDATE agents SET os = 'darwin', platform_version = '27.0', hostname = $2, last_heartbeat = now() - interval '2 days' WHERE agent_id = $1`, mac, host)
	// open is a run that started so long ago; past is how long its
	// declaration's deadline is gone, 0 for one sent as an MDM command.
	open := func(ago, past time.Duration) string {
		id := idgen.New("act-")
		sum := "Install macOS through Fleet MDM (target 27.1)"
		if past != 0 {
			sum = fmt.Sprintf("Install macOS through Fleet MDM (target 27.1, deadline %s)", time.Now().UTC().Add(-past).Format("2006-01-02T15:04"))
		}
		if err := f.st.StartAgentAction(ctx, store.AgentAction{ID: id, AgentID: mac, Kind: macOSMDMKind, Summary: sum}); err != nil {
			t.Fatal(err)
		}
		f.exec(`UPDATE agent_actions SET started_at = $2 WHERE id = $1`, id, time.Now().Add(-ago))
		return id
	}
	told := func(want int) {
		t.Helper()
		if got := len(f.notified("failed on " + host)); got != want {
			t.Errorf("told %d times, want %d", got, want)
		}
	}
	status := func(id, want string) {
		t.Helper()
		if got := f.actionStatus(mac, id); got != want {
			t.Errorf("%s is %s, want %s", id, got, want)
		}
	}

	old, newer := open(5*24*time.Hour, 48*time.Hour), open(time.Hour, -48*time.Hour)
	s.checkMacOSInstalls(ctx)
	status(old, "failed")
	status(newer, "started")
	if deleted != 0 {
		t.Error("the older run removed the newer run's declaration")
	}
	told(1)
	s.checkMacOSInstalls(ctx)
	told(1)

	// Installing at once is a deadline a day in the past: the day the Mac gets
	// counts from the start.
	now := open(time.Minute, 24*time.Hour+time.Minute)
	s.checkMacOSInstalls(ctx)
	status(now, "started")
	f.exec(`DELETE FROM agent_actions WHERE id = $1`, now)

	command := open(5*time.Hour, 0)
	s.checkMacOSInstalls(ctx)
	status(command, "failed")
	told(2)

	f.exec(`UPDATE agents SET platform_version = '27.1' WHERE agent_id = $1`, mac)
	s.checkMacOSInstalls(ctx)
	status(newer, "succeeded")
	if deleted != 1 {
		t.Errorf("the last run removed %d declarations, want 1", deleted)
	}
	told(2)
}
