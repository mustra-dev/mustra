package server

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// A command whose answer was lost waits for a session that nothing starts:
// the Mac is woken for it, but never to repeat a restart.
func TestMDMPushesAgainForAnUnansweredCommand(t *testing.T) {
	f := newUpdatesFixture(t)
	ctx := context.Background()
	mdmTestExec(t, `UPDATE mdm_devices SET last_push_at = now() - interval '5 hours'`)
	add := func(udid, user, kind, state, sentAgo string) {
		t.Helper()
		mdmTestExec(t, `INSERT INTO mdm_commands (uuid, udid, user_id, request_type, payload, state, deliveries, sent_at)
			VALUES ($1, $2, $3, $4, '', $5, 1, now() - $6::interval)`, idgen.New("cmd-"), udid, user, kind, state, sentAgo)
	}
	asked := func() []string {
		t.Helper()
		got, err := f.st.MDMDevicesToPush(ctx, time.Now().Add(-4*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(got, func(u string) bool { return !slices.Contains([]string{mdmUDIDA, mdmUDIDB, mdmUDIDC}, u) })
	}
	if got := asked(); len(got) != 0 {
		t.Fatalf("pushed to %v with nothing waiting", got)
	}
	add(mdmUDIDA, "", "DeclarativeManagement", "sent", "5 hours")
	add(mdmUDIDB, "", "DeclarativeManagement", "sent", "5 hours")
	add(mdmUDIDB, "", "RestartDevice", "sent", "5 hours")
	add(mdmUDIDC, "", "DeviceInformation", "sent", "1 minute")
	if got := asked(); !slices.Equal(got, []string{mdmUDIDA}) {
		t.Errorf("pushed to %v, want only the Mac whose answer was lost hours ago", got)
	}

	// The same on a user's own channel.
	mdmTestExec(t, `INSERT INTO mdm_users (udid, user_id, push_token, push_magic, last_push_at) VALUES ($1, 'u1', '\x01', 'm', now() - interval '5 hours')`, mdmUDIDA)
	add(mdmUDIDA, "u1", "ProfileList", "sent", "5 hours")
	users, err := f.st.MDMUsersToPush(ctx, time.Now().Add(-4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].UserID != "u1" {
		t.Errorf("pushed to the users %+v, want u1", users)
	}
}

// Not being able to read which endpoint a Mac is does not mean it is none.
func TestMDMDevicesStayLinkedWhenTheReadFails(t *testing.T) {
	f := newUpdatesFixture(t)
	ctx := context.Background()
	raw, _ := json.Marshal([]map[string]string{{"serial": "LINKTEST01"}})
	mdmTestExec(t, `UPDATE mdm_devices SET serial_number = 'LINKTEST01' WHERE udid = $1`, mdmUDIDA)
	if err := f.st.UpsertSensorData(ctx, f.agentA, "hardware", time.Now(), raw); err != nil {
		t.Fatal(err)
	}
	linked := func() string {
		t.Helper()
		d, err := f.st.GetMDMDevice(ctx, mdmUDIDA)
		if err != nil || d == nil {
			t.Fatal(d, err)
		}
		return d.AgentID
	}
	f.s.mdmRelinkDevices(ctx)
	if got := linked(); got != f.agentA {
		t.Fatalf("linked to %q, want %q", got, f.agentA)
	}
	func() {
		mdmTestExec(t, `ALTER TABLE agent_sensor_data RENAME TO agent_sensor_data_away`)
		defer mdmTestExec(t, `ALTER TABLE agent_sensor_data_away RENAME TO agent_sensor_data`)
		f.s.mdmRelinkDevices(ctx)
		f.s.mdmLinkAgent(ctx, mdmUDIDA, "LINKTEST01")
	}()
	if got := linked(); got != f.agentA {
		t.Errorf("after a failed read, linked to %q, want %q", got, f.agentA)
	}
	// A Mac that no endpoint reports any more is still unlinked.
	mdmTestExec(t, `DELETE FROM agent_sensor_data WHERE agent_id = $1`, f.agentA)
	f.s.mdmRelinkDevices(ctx)
	if got := linked(); got != "" {
		t.Errorf("linked to %q, want none", got)
	}
}
