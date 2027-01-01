package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func (ts *mdmTestServer) enrolled(t *testing.T, udid string) *fakeMac {
	t.Helper()
	mac := ts.enroll(t, ts.mintToken(t, 1), udid)
	for _, body := range []string{authenticatePlist(udid, mdmTestTopic), tokenUpdatePlist(udid)} {
		if rec := mac.send(t, ts, "/mdm/checkin", body); rec.Code != http.StatusOK {
			t.Fatalf("enrolling %s: %d %s", udid, rec.Code, rec.Body)
		}
	}
	return mac
}

// drain answers everything waiting for the Mac and returns the first
// command of the wanted type, unanswered.
func (m *fakeMac) drain(t *testing.T, ts *mdmTestServer, want string) (string, map[string]any) {
	t.Helper()
	uuid, rt, cmd := commandIn(t, m.send(t, ts, "/mdm/connect", reportPlist(m.udid, "Idle", "", "")))
	for i := 0; uuid != "" && i < 30; i++ {
		if rt == want {
			return uuid, cmd
		}
		uuid, rt, cmd = commandIn(t, m.send(t, ts, "/mdm/connect", reportPlist(m.udid, "Acknowledged", uuid, "")))
	}
	return "", nil
}

func (ts *mdmTestServer) user(t *testing.T, groups []string, perms ...string) *store.User {
	t.Helper()
	ctx := context.Background()
	u, err := ts.st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("mdm-"), "", "mdm test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ts.st.DeleteUser(context.Background(), u.ID) })
	role, err := ts.st.CreateRole(ctx, idgen.New("role-"), idgen.New("mdm-role-"), "", perms, groups)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ts.st.DeleteRole(context.Background(), role.ID) })
	if err := ts.st.AssignUserRole(ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	return u
}

// call sends a console request through the registered route, permission
// check and gate included.
func (ts *mdmTestServer) call(t *testing.T, u *store.User, pattern, id, body string) *httptest.ResponseRecorder {
	t.Helper()
	method, path, _ := strings.Cut(pattern, " ")
	for _, e := range ts.s.routeLog.entries {
		if e.Pattern == pattern {
			r := httptest.NewRequest(method, strings.Replace(path, "{id}", id, 1), strings.NewReader(body))
			r.SetPathValue("id", id)
			rec := httptest.NewRecorder()
			e.Handler.ServeHTTP(rec, r.WithContext(auth.WithUser(context.Background(), u)))
			return rec
		}
	}
	t.Fatalf("%s is not registered", pattern)
	return nil
}

// mdmTestExec changes rows the store has no reason to offer a method for.
func mdmTestExec(t *testing.T, sql string, args ...any) {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// renewedMac installs the profile a renewal command carries.
func renewedMac(t *testing.T, old *fakeMac, cmd map[string]any) *fakeMac {
	t.Helper()
	var prof struct {
		PayloadIdentifier string
		PayloadContent    []map[string]any
	}
	if err := mdm.Decode(cmd["Payload"].([]byte), &prof); err != nil {
		t.Fatal(err)
	}
	m := prof.PayloadContent[1]
	if prof.PayloadIdentifier != mdm.EnrollmentIdentifier || m["Topic"] != mdmTestTopic || m["ServerURL"] != "https://console.example.com/mdm/connect" ||
		m["CheckInURL"] != "https://console.example.com/mdm/checkin" || fmt.Sprint(m["AccessRights"]) != fmt.Sprint(mdm.AccessRightsAll) ||
		m["IdentityCertificateUUID"] != prof.PayloadContent[0]["PayloadUUID"] {
		t.Fatalf("a Mac would reject this update: %s %v", prof.PayloadIdentifier, m)
	}
	key, cert, _, err := pkcs12.DecodeChain(prof.PayloadContent[0]["PayloadContent"].([]byte), prof.PayloadContent[0]["Password"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if cert.Equal(old.cert) {
		t.Fatal("the renewal carries the old identity")
	}
	return &fakeMac{udid: old.udid, cert: cert, key: key}
}

func TestMDMIdentityRenewal(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid = mdmUDIDA
	mac := ts.enrolled(t, udid)
	other := ts.enrolled(t, mdmUDIDB)
	mac.drain(t, ts, "none")
	idle := reportPlist(udid, "Idle", "", "")
	dev := func() *store.MDMDevice {
		d, err := ts.st.GetMDMDevice(ctx, udid)
		if err != nil || d == nil {
			t.Fatal(err)
		}
		return d
	}
	renewals := func() (out []store.MDMCommand) {
		cmds, _ := ts.st.ListMDMCommands(ctx, udid, 100)
		for _, c := range cmds {
			if c.RequestType == mdm.CmdRenewIdentity {
				out = append(out, c)
			}
		}
		return out
	}

	// Thirteen months of validity left: nothing to do.
	ts.s.mdmRenewDue(ctx)
	if len(renewals()) != 0 {
		t.Fatal("renewed an identity that is not due")
	}
	expires := time.Now().Add(50 * 24 * time.Hour)
	first := dev().IdentitySerial
	mdmTestExec(t, `UPDATE mdm_identities SET not_after = $2 WHERE serial = $1`, first, expires)
	ts.s.mdmRenewDue(ctx)
	ts.s.mdmRenewDue(ctx)
	if n := len(renewals()); n != 1 {
		t.Fatalf("%d renewals queued by two passes, want 1", n)
	}

	// A renewal the Mac refuses leaves it exactly as managed as before.
	uuid, cmd := mac.drain(t, ts, mdm.CmdInstallProfile)
	if uuid == "" {
		t.Fatal("the renewal was not delivered")
	}
	refused := renewedMac(t, mac, cmd)
	stored, _ := ts.st.GetMDMCommand(ctx, uuid)
	if len(stored.Payload) != 0 {
		t.Fatal("the new identity's private key was written to the database")
	}
	if rec := mac.send(t, ts, "/mdm/connect", reportPlist(udid, "Error", uuid, "")); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	if d := dev(); !d.Enrolled || d.IdentitySerial != first || !d.HasPushToken {
		t.Fatalf("after a failed renewal: %+v", d)
	}
	if rec := mac.send(t, ts, "/mdm/connect", idle); rec.Code != http.StatusOK {
		t.Fatalf("the old identity stopped working after a failed renewal: %d", rec.Code)
	}
	// Tried again a week later, not before.
	ts.s.mdmRenewDue(ctx)
	if n := len(renewals()); n != 1 {
		t.Fatalf("retried at once: %d", n)
	}
	mdmTestExec(t, `UPDATE mdm_commands SET created_at = created_at - interval '8 days' WHERE uuid = $1`, uuid)
	ts.s.mdmRenewDue(ctx)
	if n := len(renewals()); n != 2 {
		t.Fatalf("not retried after a week: %d", n)
	}

	// Installing: Authenticate signed by the new identity proves nothing yet.
	uuid, cmd = mac.drain(t, ts, mdm.CmdInstallProfile)
	fresh := renewedMac(t, mac, cmd)
	if rec := fresh.send(t, ts, "/mdm/checkin", authenticatePlist(udid, mdmTestTopic)); rec.Code != http.StatusOK {
		t.Fatalf("authenticate under the new identity: %d", rec.Code)
	}
	if d := dev(); !d.Enrolled || d.IdentitySerial != first || !d.HasPushToken {
		t.Fatalf("an Authenticate alone changed the enrollment: %+v", d)
	}
	if rec := mac.send(t, ts, "/mdm/connect", idle); rec.Code != http.StatusOK {
		t.Fatalf("old identity refused before the new one was used: %d", rec.Code)
	}
	// The renewed identity speaks for this Mac only.
	if rec := fresh.send(t, ts, "/mdm/checkin", tokenUpdatePlist(mdmUDIDB)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a renewed identity spoke for another Mac: %d", rec.Code)
	}
	if rec := other.send(t, ts, "/mdm/connect", idle); rec.Code != http.StatusUnauthorized {
		t.Fatalf("another Mac's identity spoke for this one: %d", rec.Code)
	}
	// TokenUpdate: installed. The new identity takes over.
	if rec := fresh.send(t, ts, "/mdm/checkin", tokenUpdatePlist(udid)); rec.Code != http.StatusOK {
		t.Fatalf("token update under the new identity: %d", rec.Code)
	}
	d := dev()
	if !d.Enrolled || d.IdentitySerial != mdm.SerialHex(fresh.cert) || d.IdentityExpiresAt == nil || !d.IdentityExpiresAt.After(expires) {
		t.Fatalf("after the renewal: %+v", d)
	}
	if c, _ := ts.st.GetMDMCommand(ctx, uuid); c.State != mdm.StateAcknowledged {
		t.Fatalf("the renewal is %s although the Mac used the new identity", c.State)
	}
	// An answer already signed by the old one is still taken for a day.
	if rec := mac.send(t, ts, "/mdm/connect", reportPlist(udid, "Acknowledged", uuid, "")); rec.Code != http.StatusOK {
		t.Fatalf("late answer under the old identity: %d", rec.Code)
	}
	if dev().IdentitySerial != mdm.SerialHex(fresh.cert) {
		t.Fatal("the old identity took over again")
	}
	mdmTestExec(t, `UPDATE mdm_identities SET retire_at = now() - interval '1 second' WHERE serial = $1`, first)
	if rec := mac.send(t, ts, "/mdm/connect", idle); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a replaced identity still works after its grace: %d", rec.Code)
	}
	// Neither does the one from the refused renewal come back over it.
	if rec := refused.send(t, ts, "/mdm/connect", idle); dev().IdentitySerial != mdm.SerialHex(fresh.cert) {
		t.Fatalf("an older renewal replaced a newer identity (%d)", rec.Code)
	}
	if rec := fresh.send(t, ts, "/mdm/connect", idle); rec.Code != http.StatusOK {
		t.Fatalf("the renewed Mac cannot fetch commands: %d", rec.Code)
	}

	// By hand: once at a time, and not past the expiry.
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	const route = "POST /api/mdm/devices/{id}/renew-identity"
	if rec := ts.call(t, ts.user(t, nil, auth.PermFleetRead), route, udid, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer renewed: %d", rec.Code)
	}
	if rec := ts.call(t, op, route, udid, ""); rec.Code != http.StatusOK {
		t.Fatalf("renew: %d %s", rec.Code, rec.Body)
	}
	if rec := ts.call(t, op, route, udid, ""); rec.Code != http.StatusConflict {
		t.Fatalf("second renewal while one waits: %d", rec.Code)
	}
	mdmTestExec(t, `UPDATE mdm_identities SET not_after = now() - interval '1 day' WHERE serial = $1`, dev().IdentitySerial)
	if rec := ts.call(t, op, route, udid, ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "enroll it again") {
		t.Fatalf("renewing an expired identity: %d %s", rec.Code, rec.Body)
	}
	items, err := ts.s.guideMDM(ctx)
	if err != nil || len(items) != 1 || items[0].key != "identity-expired" {
		t.Fatalf("guide: %+v %v", items, err)
	}
}

func TestMDMExpiryGuideItems(t *testing.T) {
	now := time.Now()
	at := func(days int) *time.Time { v := now.Add(time.Duration(days) * 24 * time.Hour); return &v }
	items := mdmExpiryItems([]store.MDMDevice{
		{UDID: "a", DeviceName: "far", Enrolled: true, IdentityExpiresAt: at(45)},
		{UDID: "b", DeviceName: "soon", Enrolled: true, IdentityExpiresAt: at(20)},
		{UDID: "c", DeviceName: "gone", Enrolled: true, IdentityExpiresAt: at(-1)},
		{UDID: "d", DeviceName: "left", IdentityExpiresAt: at(-1)},
		{UDID: "e", DeviceName: "unrecorded", Enrolled: true},
	}, now)
	if len(items) != 2 || items[0].count != 1 || !strings.Contains(items[0].detail, "gone") || items[1].count != 1 || !strings.Contains(items[1].detail, "soon") {
		t.Fatalf("%+v", items)
	}
}

func TestMDMBulkCommands(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const route = "POST /api/mdm/commands"
	ts.enrolled(t, mdmUDIDA)
	ts.enrolled(t, mdmUDIDB)
	ts.enrolled(t, mdmUDIDC)
	agentA, agentB := idgen.New("agt-"), idgen.New("agt-")
	_ = ts.st.SetMDMDeviceAgent(ctx, mdmUDIDA, agentA)
	_ = ts.st.SetMDMDeviceAgent(ctx, mdmUDIDB, agentB)
	group := func(members ...string) string {
		id := idgen.New("grp-")
		if _, err := ts.st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: id, Name: id, Kind: "static", MemberIDs: members}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _, _ = ts.st.DeleteComputerGroupAndOrphans(context.Background(), id) })
		return id
	}
	both, onlyA, noMac := group(agentA, agentB, "agt-a-linux-box"), group(agentA), group("agt-a-linux-box")
	ts.s.invalidateAccess()
	admin := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	count := func() (n int) {
		for _, u := range []string{mdmUDIDA, mdmUDIDB, mdmUDIDC} {
			c, _ := ts.st.ListMDMCommands(ctx, u, 500)
			n += len(c)
		}
		return n
	}

	before := count()
	many := make([]string, mdmBulkMax+1)
	for i := range many {
		many[i] = fmt.Sprintf(`"0000FE00-DDDD-4000-8000-%012d"`, i)
	}
	refusals := []struct {
		name, body string
		code       int
	}{
		{"erase", `{"request_type":"EraseDevice","udids":["` + mdmUDIDA + `"]}`, 400},
		{"lock", `{"request_type":"DeviceLock","udids":["` + mdmUDIDA + `"]}`, 400},
		{"restart", `{"request_type":"RestartDevice","udids":["` + mdmUDIDA + `"]}`, 400},
		{"renewal", `{"request_type":"RenewIdentity","udids":["` + mdmUDIDA + `"]}`, 400},
		{"passcode", `{"request_type":"ClearPasscode","udids":["` + mdmUDIDA + `"]}`, 400},
		{"no command", `{"udids":["` + mdmUDIDA + `"]}`, 400},
		{"nobody named", `{"request_type":"ProfileList"}`, 400},
		{"empty list", `{"request_type":"ProfileList","udids":[]," group_id":""}`, 400},
		{"blank names", `{"request_type":"ProfileList","udids":[" "],"group_id":" "}`, 400},
		{"both", `{"request_type":"ProfileList","udids":["` + mdmUDIDA + `"],"group_id":"` + both + `"}`, 400},
		{"deleted group", `{"request_type":"ProfileList","group_id":"grp-gone"}`, 404},
		{"group without a Mac", `{"request_type":"ProfileList","group_id":"` + noMac + `"}`, 409},
		{"empty group", `{"request_type":"ProfileList","group_id":"` + group() + `"}`, 409},
		{"too many", `{"request_type":"ProfileList","udids":[` + strings.Join(many, ",") + `]}`, 400},
		{"unenroll", `{"request_type":"RemoveProfile","identifier":"` + mdm.EnrollmentIdentifier + `","group_id":"` + both + `"}`, 400},
		{"no profile", `{"request_type":"InstallProfile","group_id":"` + both + `"}`, 400},
		{"unknown profile", `{"request_type":"InstallProfile","profile_id":"mdmp-gone","group_id":"` + both + `"}`, 404},
	}
	for _, c := range refusals {
		if rec := ts.call(t, admin, route, "", c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", c.name, rec.Code, strings.TrimSpace(rec.Body.String()), c.code)
		}
	}
	if rec := ts.call(t, ts.user(t, nil, auth.PermFleetRead), route, "", `{"request_type":"ProfileList","group_id":"`+both+`"}`); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer sent commands: %d", rec.Code)
	}
	// Somebody who manages A only: B, a group with B in it, and the Mac no
	// endpoint is linked to are each out of reach, and nothing is sent.
	limited := ts.user(t, []string{onlyA}, auth.PermDeployManage, auth.PermFleetRead)
	for name, body := range map[string]string{
		"named":    `{"request_type":"ProfileList","udids":["` + mdmUDIDA + `","` + mdmUDIDB + `"]}`,
		"group":    `{"request_type":"ProfileList","group_id":"` + both + `"}`,
		"unlinked": `{"request_type":"ProfileList","udids":["` + mdmUDIDA + `","` + mdmUDIDC + `"]}`,
	} {
		if rec := ts.call(t, limited, route, "", body); rec.Code != http.StatusForbidden {
			t.Errorf("limited, %s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if n := count(); n != before {
		t.Fatalf("refused requests queued %d command(s)", n-before)
	}
	if rec := ts.call(t, limited, route, "", `{"request_type":"ProfileList","group_id":"`+onlyA+`"}`); rec.Code != http.StatusOK {
		t.Errorf("limited, own group: %d %s", rec.Code, rec.Body)
	}
	// Taking a waiting command back is theirs on A alone too.
	if rec := ts.call(t, admin, route, "", `{"request_type":"SecurityInfo","udids":["`+mdmUDIDA+`","`+mdmUDIDB+`","`+mdmUDIDC+`"]}`); rec.Code != http.StatusOK {
		t.Fatalf("queue: %d %s", rec.Code, rec.Body)
	}
	const cancel = "POST /api/mdm/devices/{id}/commands/{command}/cancel"
	for udid, want := range map[string]int{mdmUDIDA: http.StatusOK, mdmUDIDB: http.StatusForbidden, mdmUDIDC: http.StatusForbidden} {
		cmds, err := ts.st.ListMDMCommands(ctx, udid, 1)
		if err != nil || len(cmds) != 1 {
			t.Fatal(cmds, err)
		}
		rec := serveGated(ts.s, cancel, "POST", "/api/mdm/devices/"+udid+"/commands/"+cmds[0].UUID+"/cancel", "", limited, map[string]string{"id": udid, "command": cmds[0].UUID})
		if rec.Code != want {
			t.Errorf("limited, cancel on %s: %d %s, want %d", udid, rec.Code, rec.Body, want)
		}
	}

	// A group: its two Macs, each with its own command and audit row, and
	// not the third Mac.
	before = count()
	rec := ts.call(t, admin, route, "", `{"request_type":"SecurityInfo","group_id":"`+both+`"}`)
	var got mdmBulkResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || got.Queued != 2 || got.Failed != 0 || len(got.Results) != 2 || count() != before+2 {
		t.Fatalf("group: %d %s", rec.Code, rec.Body)
	}
	for _, r := range got.Results {
		c, _ := ts.st.GetMDMCommand(ctx, r.CommandUUID)
		if c == nil || c.UDID != r.UDID || c.UDID == mdmUDIDC || c.RequestedBy != admin.Username {
			t.Fatalf("result %+v has command %+v", r, c)
		}
	}
	rows, err := ts.st.ListAuditEvents(ctx, "", admin.Username, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	audited := map[string]bool{}
	for _, a := range rows {
		if a.Action == "mdm.command" {
			audited[a.AgentID] = true
		}
	}
	if !audited[agentA] || !audited[agentB] {
		t.Fatalf("not audited per Mac: %v", audited)
	}
	// Named Macs answer one by one; a repeated name counts once.
	rec = ts.call(t, admin, route, "", `{"request_type":"ProfileList","udids":["`+mdmUDIDC+`","`+mdmUDIDC+`","0000FE00-EEEE-4000-8000-00000000000E"]}`)
	got = mdmBulkResponse{}
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || got.Queued != 1 || got.Failed != 1 || got.Results[1].Error != "no such device" {
		t.Fatalf("named: %d %s", rec.Code, rec.Body)
	}

	// With an action group on the module, a Mac no endpoint is linked to is
	// in none of its computer groups, sent to alone or with others.
	if _, err := ts.st.UpsertActionGroup(ctx, store.ActionGroup{Module: "mdm", GroupIDs: []string{both}, Enabled: true, UpdatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ts.st.DeleteActionGroup(context.Background(), "mdm") })
	ts.s.invalidateAccess()
	before = count()
	const one = "POST /api/mdm/devices/{id}/commands"
	if rec := ts.call(t, admin, one, mdmUDIDC, `{"request_type":"ProfileList"}`); rec.Code != http.StatusForbidden || count() != before {
		t.Errorf("an unlinked Mac outside the action group: %d %s", rec.Code, rec.Body)
	}
	if rec := ts.call(t, admin, route, "", `{"request_type":"ProfileList","udids":["`+mdmUDIDA+`","`+mdmUDIDC+`"]}`); rec.Code != http.StatusForbidden || count() != before {
		t.Errorf("an unlinked Mac outside the action group, with another: %d %s", rec.Code, rec.Body)
	}
	if rec := ts.call(t, admin, one, mdmUDIDA, `{"request_type":"ProfileList"}`); rec.Code != http.StatusOK {
		t.Errorf("a Mac inside the action group: %d %s", rec.Code, rec.Body)
	}
}

// A policy that asks from a number of devices on counts the Macs no
// endpoint is linked to.
func TestMDMApprovalCountsUnlinkedMacs(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	ts.enrolled(t, mdmUDIDA)
	ts.enrolled(t, mdmUDIDB)
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	pol := store.ApprovalPolicy{ID: idgen.New("pol-"), Name: idgen.New("mdm-"), Module: "mdm", MinDevices: 1, Enabled: true}
	t.Cleanup(func() { _ = ts.st.DeleteApprovalPolicy(context.Background(), pol.ID) })
	for _, c := range []struct {
		min             int
		route, id, body string
		want            int
	}{
		{1, "POST /api/mdm/devices/{id}/commands", mdmUDIDA, `{"request_type":"ProfileList"}`, http.StatusAccepted},
		{2, "POST /api/mdm/devices/{id}/commands", mdmUDIDA, `{"request_type":"ProfileList"}`, http.StatusOK},
		{2, "POST /api/mdm/commands", "", `{"request_type":"ProfileList","udids":["` + mdmUDIDA + `","` + mdmUDIDB + `"]}`, http.StatusAccepted},
		{3, "POST /api/mdm/commands", "", `{"request_type":"ProfileList","udids":["` + mdmUDIDA + `","` + mdmUDIDB + `"]}`, http.StatusOK},
	} {
		pol.MinDevices = c.min
		if err := ts.st.UpsertApprovalPolicy(ctx, pol); err != nil {
			t.Fatal(err)
		}
		if rec := ts.call(t, op, c.route, c.id, c.body); rec.Code != c.want {
			t.Errorf("from %d devices on, %s: %d %s, want %d", c.min, c.route, rec.Code, rec.Body, c.want)
		}
	}
}

func mdmTestProfile(uuid, password string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>com.example.wifi</string><key>PayloadDisplayName</key><string>Office Wi-Fi</string><key>PayloadUUID</key><string>` + uuid + `</string>
<key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.wifi.managed</string><key>PayloadIdentifier</key><string>com.example.wifi.1</string>
<key>Password</key><string>` + password + `</string></dict></array></dict></plist>`)
}

func TestMDMProfileCoverageAndHistory(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	macA, macB := ts.enrolled(t, mdmUDIDA), ts.enrolled(t, mdmUDIDB)
	macA.drain(t, ts, "none")
	macB.drain(t, ts, "none")
	content := func(uuid, pw string) string {
		return base64.StdEncoding.EncodeToString(mdmTestProfile(uuid, pw))
	}
	mdmTestExec(t, `DELETE FROM mdm_profile_history WHERE identifier = 'com.example.wifi'`)

	rec := ts.call(t, op, "POST /api/mdm/profiles", "", `{"name":"Wi-Fi","content":"`+content("V1", "hunter-one")+`"}`)
	var p store.MDMProfile
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	t.Cleanup(func() { _, _ = ts.st.DeleteMDMProfile(context.Background(), p.ID, "test") })
	macs := func() mdmProfileMacsResponse {
		t.Helper()
		rec := ts.call(t, op, "GET /api/mdm/profiles/{id}/macs", p.ID, "")
		var v mdmProfileMacsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &v); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("macs: %d %s", rec.Code, rec.Body)
		}
		return v
	}
	list := func(uuids ...string) string {
		s := `<key>ProfileList</key><array>`
		for _, u := range uuids {
			s += `<dict><key>PayloadIdentifier</key><string>com.example.wifi</string><key>PayloadUUID</key><string>` + u + `</string></dict>`
		}
		return s + `</array>`
	}
	report := func(m *fakeMac, uuids ...string) {
		t.Helper()
		dev, _ := ts.st.GetMDMDevice(ctx, m.udid)
		if _, err := ts.s.mdmEnqueue(ctx, dev, mdm.CmdProfileList, mdm.CommandParams{}, "", "t", ""); err != nil {
			t.Fatal(err)
		}
		uuid, _ := m.drain(t, ts, mdm.CmdProfileList)
		m.send(t, ts, "/mdm/connect", reportPlist(m.udid, "Acknowledged", uuid, list(uuids...)))
		m.drain(t, ts, "none")
	}
	install := func(m *fakeMac) string {
		t.Helper()
		if rec := ts.call(t, op, "POST /api/mdm/commands", "", `{"request_type":"InstallProfile","profile_id":"`+p.ID+`","udids":["`+m.udid+`"]}`); rec.Code != http.StatusOK {
			t.Fatalf("install: %d %s", rec.Code, rec.Body)
		}
		uuid, _ := m.drain(t, ts, mdm.CmdInstallProfile)
		return uuid
	}

	if v := macs(); len(v.Macs) != 0 || v.NotReported != 2 {
		t.Fatalf("nobody asked yet: %+v", v)
	}
	report(macB)
	if v := macs(); len(v.Macs) != 0 || v.NotReported != 1 || v.Without != 1 {
		t.Fatalf("B lacks it: %+v", v)
	}
	// Sent, then acknowledged, then confirmed by a profile list.
	uuid := install(macA)
	if v := macs(); len(v.Macs) != 1 || v.Macs[0].Version != "none" || !v.Macs[0].Unconfirmed || v.Macs[0].SentState != "sent" || v.Macs[0].SentBy != op.Username {
		t.Fatalf("sent: %+v", v)
	}
	u, rt, _ := commandIn(t, macA.send(t, ts, "/mdm/connect", reportPlist(mdmUDIDA, "Acknowledged", uuid, "")))
	if rt != mdm.CmdProfileList {
		t.Fatalf("after an install the list is asked for, got %q", rt)
	}
	if v := macs(); !v.Macs[0].Unconfirmed {
		t.Fatalf("acknowledged is not confirmed: %+v", v)
	}
	macA.send(t, ts, "/mdm/connect", reportPlist(mdmUDIDA, "Acknowledged", u, list("V1")))
	if v := macs(); v.Macs[0].Version != "current" || v.Macs[0].Unconfirmed || v.Macs[0].ReportedAt == nil {
		t.Fatalf("confirmed: %+v", v)
	}

	// Replaced: A has an older version now, B one this library never held.
	put := func(body string) *httptest.ResponseRecorder {
		return ts.call(t, op, "PUT /api/mdm/profiles/{id}", p.ID, body)
	}
	otherID := base64.StdEncoding.EncodeToString(bytes.ReplaceAll(mdmTestProfile("V2", "x"), []byte("com.example.wifi<"), []byte("com.example.vpn<")))
	for name, c := range map[string]struct {
		body string
		code int
	}{
		"another identifier": {`{"content":"` + otherID + `"}`, 400}, "same content": {`{"content":"` + content("V1", "hunter-one") + `"}`, 400},
		"nothing": {`{}`, 400}, "not a profile": {`{"content":"aGk="}`, 400},
	} {
		if rec := put(c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := put(`{"name":"Office Wi-Fi","content":"` + content("V2", "hunter-two") + `"}`); rec.Code != http.StatusOK {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body)
	}
	report(macB, "SOMEBODY-ELSES")
	v := macs()
	if len(v.Macs) != 2 || v.Macs[0].Version != "older" || v.Macs[1].Version != "different" {
		t.Fatalf("after replacing: %+v", v)
	}
	// Edited with the same PayloadUUID: only what mustra last installed can
	// tell the two apart.
	if rec := put(`{"content":"` + content("V2", "hunter-three") + `"}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	report(macB, "V2")
	if v := macs(); v.Macs[1].Version != "unknown" {
		t.Fatalf("shared UUID, never installed from here: %+v", v.Macs[1])
	}
	uuid = install(macB)
	macB.send(t, ts, "/mdm/connect", reportPlist(mdmUDIDB, "Acknowledged", uuid, ""))
	macB.drain(t, ts, "none")
	report(macB, "V2")
	if v := macs(); v.Macs[1].Version != "current" {
		t.Fatalf("shared UUID, installed: %+v", v.Macs[1])
	}
	if rec := put(`{"content":"` + content("V2", "hunter-four") + `"}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	if v := macs(); v.Macs[1].Version != "older" {
		t.Fatalf("shared UUID, replaced since: %+v", v.Macs[1])
	}

	rec = ts.call(t, op, "GET /api/mdm/profiles/{id}/history", p.ID, "")
	var h mdmProfileHistoryResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &h)
	if len(h.Changes) != 4 || h.Changes[3].Action != "added" || h.Changes[2].Action != "replaced" || h.Changes[2].Actor != op.Username ||
		strings.Join(h.Changes[2].Changes, "|") != "Renamed from Wi-Fi to Office Wi-Fi|com.apple.wifi.managed: changed Password" {
		t.Fatalf("history: %s", rec.Body)
	}
	rows, _ := ts.st.ListAuditEvents(ctx, "", op.Username, "", 200)
	audit, _ := json.Marshal(rows)
	if strings.Contains(rec.Body.String(), "hunter") || bytes.Contains(audit, []byte("hunter")) {
		t.Fatal("a password reached the history or the audit log")
	}
	if rec := ts.call(t, ts.user(t, nil, auth.PermFleetRead), "GET /api/mdm/profiles/{id}/history", p.ID, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer read the history: %d", rec.Code)
	}
	// Deleted: the history says by whom and stays.
	if rec := ts.call(t, op, "DELETE /api/mdm/profiles/{id}", p.ID, ""); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	if l, _, _ := ts.st.ListMDMProfileHistory(ctx, p.ID); len(l) != 5 || l[0].Action != "deleted" || l[0].Actor != op.Username {
		t.Fatalf("after deleting: %+v", l)
	}
}

// An approval is for the profile as it was when somebody asked.
func TestMDMApprovedInstallRefusesAChangedProfile(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	ts.enrolled(t, mdmUDIDA)
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	data := mdmTestProfile("V1", "one")
	p := store.MDMProfile{ID: idgen.New("mdmp-"), Name: "Wi-Fi", Identifier: "com.example.wifi", Content: data, SHA256: profileSHA256(data)}
	if err := ts.st.CreateMDMProfile(ctx, p, "V1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ts.st.DeleteMDMProfile(context.Background(), p.ID, "test") })
	pol := store.ApprovalPolicy{ID: idgen.New("pol-"), Name: idgen.New("mdm-"), Module: "mdm", Enabled: true}
	if err := ts.st.UpsertApprovalPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ts.st.DeleteApprovalPolicy(context.Background(), pol.ID) })
	ask := func() *store.ApprovalRequest {
		t.Helper()
		rec := ts.call(t, op, "POST /api/mdm/commands", "", `{"request_type":"InstallProfile","profile_id":"`+p.ID+`","udids":["`+mdmUDIDA+`"]}`)
		var parked struct {
			RequestID string `json:"request_id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &parked)
		req, err := ts.st.GetApprovalRequest(ctx, parked.RequestID)
		if rec.Code != http.StatusAccepted || err != nil || req == nil {
			t.Fatalf("not parked: %d %s", rec.Code, rec.Body)
		}
		return req
	}
	stale := ask()
	if rec := ts.call(t, op, "PUT /api/mdm/profiles/{id}", p.ID, `{"content":"`+base64.StdEncoding.EncodeToString(mdmTestProfile("V2", "two"))+`"}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	fresh := ask()
	for _, c := range []struct {
		req   *store.ApprovalRequest
		state string
	}{{stale, "failed"}, {fresh, "approved"}} {
		approveAndRun(t, ts.s, *c.req)
		if got, _ := ts.st.GetApprovalRequest(ctx, c.req.ID); got.State != c.state {
			t.Errorf("replay: %s %s, want %s", got.State, got.Outcome, c.state)
		}
	}
}
