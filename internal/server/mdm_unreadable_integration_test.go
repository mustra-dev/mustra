package server

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/store"
)

// A command the server cannot decrypt any more, as after its encryption key
// was replaced, fails with the reason. The ones behind it go out in the same
// session: the Mac only asks again when it is woken again.
func TestMDMUnreadableCommandDoesNotHoldUpTheQueue(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	mac := ts.enroll(t, ts.mintToken(t, 1), mdmUDIDA)
	for _, body := range []string{authenticatePlist(mdmUDIDA, mdmTestTopic), tokenUpdatePlist(mdmUDIDA)} {
		if rec := mac.send(t, ts, "/mdm/checkin", body); rec.Code != http.StatusOK {
			t.Fatalf("check-in: %d %s", rec.Code, rec.Body)
		}
	}
	mdmTestExec(t, `DELETE FROM mdm_commands WHERE udid = '`+mdmUDIDA+`'`)
	dev, err := ts.st.GetMDMDevice(ctx, mdmUDIDA)
	if err != nil || dev == nil {
		t.Fatal(dev, err)
	}
	var broken []*store.MDMCommand
	for range 2 {
		c, err := ts.s.mdmEnqueue(ctx, dev, mdm.CmdDeviceLock, mdm.CommandParams{}, "", "alice", "")
		if err != nil {
			t.Fatal(err)
		}
		mdmTestExec(t, `UPDATE mdm_commands SET payload = 'vault:bm90IHNlYWxlZCBieSB0aGlzIGtleQ==' WHERE uuid = '`+c.UUID+`'`)
		broken = append(broken, c)
	}
	want, err := ts.s.mdmEnqueue(ctx, dev, mdm.CmdSecurityInfo, mdm.CommandParams{}, "", "alice", "")
	if err != nil {
		t.Fatal(err)
	}

	got, rt, _ := commandIn(t, mac.send(t, ts, "/mdm/connect", reportPlist(mdmUDIDA, "Idle", "", "")))
	if got != want.UUID {
		t.Errorf("sent %q %s, want the security info behind the broken commands", got, rt)
	}
	pool, err := pgxpool.New(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, c := range broken {
		cmd, err := ts.st.GetMDMCommand(ctx, c.UUID)
		if err != nil || cmd == nil || cmd.State != mdm.StateError || cmd.FinishedAt == nil || !strings.Contains(string(cmd.ErrorChain), "could not be decrypted") {
			t.Errorf("the broken command: %+v %v", cmd, err)
		}
		var audited int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'mdm.command_result' AND outcome = 'failed' AND strpos(detail, $1) > 0`, c.UUID).Scan(&audited); err != nil || audited != 1 {
			t.Errorf("%d audit entries for the failed command, want 1 (%v)", audited, err)
		}
	}
}
