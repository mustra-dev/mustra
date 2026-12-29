package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func checkinPlist(typ, udid, extra string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>MessageType</key><string>` + typ + `</string>
<key>UDID</key><string>` + udid + `</string>` + extra + `</dict></plist>`
}

func bootstrapKey(token string) string {
	return `<key>BootstrapToken</key><data>` + base64.StdEncoding.EncodeToString([]byte(token)) + `</data>`
}

// fetchToken asks for the bootstrap token as the Mac.
func (m *fakeMac) fetchToken(t *testing.T, ts *mdmTestServer, udid string) string {
	t.Helper()
	rec := m.send(t, ts, "/mdm/checkin", checkinPlist("GetBootstrapToken", udid, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("GetBootstrapToken: %d %s", rec.Code, rec.Body)
	}
	var got struct{ BootstrapToken []byte }
	if err := mdm.Decode(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%v in %s", err, rec.Body)
	}
	return string(got.BootstrapToken)
}

func TestMDMBootstrapToken(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid, secret = mdmUDIDA, "bootstrap-SECRET-one"
	mac, other := ts.enrolled(t, udid), ts.enrolled(t, mdmUDIDB)
	viewer := ts.user(t, nil, auth.PermFleetRead)
	since := func() *time.Time {
		d, _ := ts.st.GetMDMDevice(ctx, udid)
		return d.BootstrapTokenSince
	}
	set := func(m *fakeMac, udid, extra string) int {
		return m.send(t, ts, "/mdm/checkin", checkinPlist("SetBootstrapToken", udid, extra)).Code
	}
	if got := mac.fetchToken(t, ts, udid); got != "" || since() != nil {
		t.Fatalf("a token before any was stored: %q", got)
	}
	if code := set(mac, udid, bootstrapKey(secret)); code != http.StatusOK {
		t.Fatalf("store: %d", code)
	}
	first := since()
	if got := mac.fetchToken(t, ts, udid); got != secret || first == nil {
		t.Fatalf("got back %q, since %v", got, first)
	}
	// The identity names the Mac when the message does not.
	rec := mac.send(t, ts, "/mdm/checkin", `<plist version="1.0"><dict><key>MessageType</key><string>GetBootstrapToken</string></dict></plist>`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), base64.StdEncoding.EncodeToString([]byte(secret))) {
		t.Fatalf("without a UDID: %d", rec.Code)
	}
	if set(mac, udid, bootstrapKey(secret)); !since().Equal(*first) {
		t.Fatal("the same token again moved the date it is held since")
	}

	// Another Mac, an identity of nobody yet, and no signature at all.
	fresh := ts.enroll(t, ts.mintToken(t, 1), udid)
	for name, m := range map[string]*fakeMac{"another Mac": other, "an unbound identity": fresh} {
		if rec := m.send(t, ts, "/mdm/checkin", checkinPlist("GetBootstrapToken", udid, "")); rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "Bootstrap") {
			t.Errorf("%s read the token: %d", name, rec.Code)
		}
		if code := set(m, udid, bootstrapKey("evil")); code != http.StatusUnauthorized {
			t.Errorf("%s replaced the token: %d", name, code)
		}
	}
	if rec := (&fakeMac{cert: fresh.cert, key: fresh.key}).send(t, ts, "/mdm/checkin", `<plist version="1.0"><dict><key>MessageType</key><string>GetBootstrapToken</string></dict></plist>`); rec.Code != http.StatusUnauthorized {
		t.Errorf("an unbound identity naming nobody: %d", rec.Code)
	}
	if got := other.fetchToken(t, ts, mdmUDIDB); got != "" {
		t.Fatalf("the other Mac holds %q", got)
	}
	user := `<key>UserID</key><string>4F1E2D3C-5B6A-4798-8A9B-0C1D2E3F4A5B</string>`
	if rec := mac.send(t, ts, "/mdm/checkin", checkinPlist("GetBootstrapToken", udid, user)); rec.Code != http.StatusGone {
		t.Errorf("read on a user's channel: %d", rec.Code)
	}

	// Sealed at rest, for this Mac only, and in nothing the console serves.
	sealed, _ := ts.st.GetMDMBootstrapToken(ctx, udid)
	if !strings.HasPrefix(sealed, "vault:") || strings.Contains(sealed, secret) {
		t.Fatalf("stored as %q", sealed)
	}
	if _, err := ts.s.mdmOpen(mdmBootstrapAAD(mdmUDIDB), sealed); err == nil {
		t.Fatal("the sealed token opens for another Mac")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	seen := ts.call(t, viewer, "GET /api/mdm/devices/{id}", udid, "").Body.String() + ts.call(t, viewer, "GET /api/mdm/devices", "", "").Body.String()
	rows, err := ts.st.ListAuditEvents(ctx, "", mdmDeviceActor, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := json.Marshal(rows)
	if !bytes.Contains(audit, []byte("mdm.bootstrap_token_stored")) || !bytes.Contains(audit, []byte("mdm.bootstrap_token_returned")) || !strings.Contains(seen, "bootstrap_token_since") {
		t.Fatal("storing or returning it is not audited, or the console cannot tell it is held")
	}
	for _, s := range []string{secret, b64, sealed} {
		if strings.Contains(seen, s) || bytes.Contains(audit, []byte(s)) {
			t.Fatal("the token is in an API answer or the audit log")
		}
	}

	// Empty means forget it.
	if set(mac, udid, ""); since() != nil || mac.fetchToken(t, ts, udid) != "" {
		t.Fatal("not removed by an empty token")
	}
	// Leaving and enrolling under another identity: anybody with a link can
	// name this UDID now, and gets nothing the last enrollment left.
	set(mac, udid, bootstrapKey(secret))
	if rec := mac.send(t, ts, "/mdm/checkin", checkinPlist("CheckOut", udid, "")); rec.Code != http.StatusOK || since() != nil {
		t.Fatalf("after check-out the token is still held (%d)", rec.Code)
	}
	set(mac, udid, bootstrapKey(secret))
	if rec := fresh.send(t, ts, "/mdm/checkin", authenticatePlist(udid, mdmTestTopic)); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	if got := fresh.fetchToken(t, ts, udid); got != "" {
		t.Fatal("a new enrollment was handed the last one's token")
	}
	fresh.send(t, ts, "/mdm/checkin", tokenUpdatePlist(udid))
	if got := fresh.fetchToken(t, ts, udid); got != "" || since() != nil {
		t.Fatal("a new enrollment was handed the last one's token")
	}
}

// capabilitiesOf reads what an enrollment profile announces.
func capabilitiesOf(t *testing.T, profile []byte) string {
	t.Helper()
	var prof struct{ PayloadContent []map[string]any }
	if err := mdm.Decode(profile, &prof); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprint(prof.PayloadContent[1]["ServerCapabilities"])
}

// A renewal adds the bootstrap token and never touches the user channel,
// which a Mac refuses to have added.
func TestMDMRenewalKeepsTheUserChannelAsItWas(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	for _, had := range []bool{true, false} {
		udid := map[bool]string{true: mdmUDIDA, false: mdmUDIDB}[had]
		mac := ts.enrolled(t, udid)
		dev, _ := ts.st.GetMDMDevice(ctx, udid)
		if !dev.AnnouncesBootstrapToken || !dev.AnnouncesUserChannel {
			t.Fatalf("a new enrollment: %+v", dev)
		}
		if !had { // enrolled by a release before this one
			mdmTestExec(t, `UPDATE mdm_identities SET bootstrap_token = false, user_channel = false WHERE serial = $1`, dev.IdentitySerial)
			dev, _ = ts.st.GetMDMDevice(ctx, udid)
			if dev.AnnouncesBootstrapToken {
				t.Fatal("an old enrollment claims to announce the bootstrap token")
			}
		}
		if _, err := ts.s.mdmQueueRenewal(ctx, dev, "t", ""); err != nil {
			t.Fatal(err)
		}
		_, cmd := mac.drain(t, ts, mdm.CmdInstallProfile)
		want := "[com.apple.mdm.bootstraptoken]"
		if had {
			want = "[com.apple.mdm.bootstraptoken com.apple.mdm.per-user-connections]"
		}
		if got := capabilitiesOf(t, cmd["Payload"].([]byte)); got != want {
			t.Errorf("user channel before = %v: the renewal announces %s, want %s", had, got, want)
		}
		renewed := renewedMac(t, mac, cmd)
		renewed.send(t, ts, "/mdm/checkin", tokenUpdatePlist(udid))
		if dev, _ = ts.st.GetMDMDevice(ctx, udid); !dev.AnnouncesBootstrapToken || dev.AnnouncesUserChannel != had {
			t.Errorf("after the renewal: %+v", dev)
		}
		if !had {
			if rec := renewed.send(t, ts, "/mdm/checkin", userTokenPlist(udid, mdmTestUserA, "jdoe")); rec.Code != http.StatusGone {
				t.Errorf("a user on a Mac without the user channel: %d", rec.Code)
			}
		}
	}
}

func TestMDMSoftwareUpdates(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid, key = mdmUDIDA, "MSU_UPDATE_24C101_patch_15.2_minor"
	const route, bulk = "POST /api/mdm/devices/{id}/commands", "POST /api/mdm/commands"
	mac := ts.enrolled(t, udid)
	ts.enrolled(t, mdmUDIDB)
	mac.drain(t, ts, "none")
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	install := `{"request_type":"ScheduleOSUpdate","product_key":"` + key + `","install_action":"InstallASAP"}`
	view := func() mdmUpdatesView {
		t.Helper()
		rec := ts.call(t, op, "GET /api/mdm/devices/{id}", udid, "")
		var v mdmDeviceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %v", rec.Code, err)
		}
		return v.Updates
	}
	answer := func(want, extra string) (next string) {
		t.Helper()
		uuid, _ := mac.drain(t, ts, want)
		if uuid == "" {
			t.Fatalf("the Mac was not sent %s", want)
		}
		_, next, _ = commandIn(t, mac.send(t, ts, "/mdm/connect", reportPlist(udid, "Acknowledged", uuid, extra)))
		return next
	}
	list := func(keys ...string) string {
		s := `<key>AvailableOSUpdates</key><array>`
		for _, k := range keys {
			s += `<dict><key>ProductKey</key><string>` + k + `</string><key>HumanReadableName</key><string>macOS Sequoia 15.2</string><key>Version</key><string>15.2</string>
<key>RestartRequired</key><true/><key>DownloadSize</key><integer>3221225472</integer></dict>`
		}
		return s + `</array>`
	}
	count := func() int { c, _ := ts.st.ListMDMUpdateCommands(ctx, udid); return len(c) }

	// Nothing is sent that the Mac has not listed.
	if rec := ts.call(t, op, route, udid, install); rec.Code != http.StatusConflict {
		t.Fatalf("an update nobody listed: %d %s", rec.Code, rec.Body)
	}
	if rec := ts.call(t, op, route, udid, `{"request_type":"AvailableOSUpdates"}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	answer(mdm.CmdAvailableOSUpdates, list(key))
	if v := view(); !v.Supported || len(v.Available) != 1 || v.Available[0].DownloadBytes != 3221225472 || !v.Available[0].RestartRequired || !v.Available[0].MacOS {
		t.Fatalf("listed: %+v", v)
	}

	// Refusals: who, how, and never several Macs at once.
	for name, c := range map[string]struct {
		u     *store.User
		route string
		body  string
		code  int
	}{
		"a viewer":       {ts.user(t, nil, auth.PermFleetRead), route, install, 403},
		"no action":      {op, route, `{"request_type":"ScheduleOSUpdate","product_key":"` + key + `"}`, 400},
		"Default":        {op, route, `{"request_type":"ScheduleOSUpdate","product_key":"` + key + `","install_action":"Default"}`, 400},
		"another update": {op, route, `{"request_type":"ScheduleOSUpdate","product_key":"nope","install_action":"InstallASAP"}`, 409},
		"named Macs":     {op, bulk, `{"request_type":"ScheduleOSUpdate","udids":["` + udid + `"]}`, 400},
		"deleted group":  {op, bulk, `{"request_type":"ScheduleOSUpdate","group_id":"grp-gone"}`, 400},
		"list, deleted":  {op, bulk, `{"request_type":"AvailableOSUpdates","group_id":"grp-gone"}`, 404},
		"list, nobody":   {op, bulk, `{"request_type":"AvailableOSUpdates"}`, 400},
	} {
		if rec := ts.call(t, c.u, c.route, udid, c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.code)
		}
	}
	if count() != 0 {
		t.Fatal("a refused update was queued")
	}

	// Sent, scheduled, downloading, installed; "acknowledged" is not the end.
	if rec := ts.call(t, op, route, udid, install); rec.Code != http.StatusOK {
		t.Fatalf("install: %d %s", rec.Code, rec.Body)
	}
	if v := view(); len(v.Requested) != 1 || v.Requested[0].State != mdm.UpdateWaiting || v.Requested[0].Name != "macOS Sequoia 15.2" || v.Requested[0].RequestedBy != op.Username {
		t.Fatalf("queued: %+v", v.Requested)
	}
	if next := answer(mdm.CmdScheduleOSUpdate, `<key>UpdateResults</key><array><dict><key>ProductKey</key><string>`+key+`</string>
<key>InstallAction</key><string>InstallASAP</string><key>Status</key><string>Downloading</string></dict></array>`); next != mdm.CmdOSUpdateStatus {
		t.Fatalf("after scheduling, the progress is asked for; got %q", next)
	}
	if s := view().Requested[0].State; s != mdm.UpdateAccepted {
		t.Fatalf("acknowledged: %s", s)
	}
	answer(mdm.CmdOSUpdateStatus, `<key>OSUpdateStatus</key><array><dict><key>ProductKey</key><string>`+key+`</string><key>IsDownloaded</key><false/>
<key>DownloadPercentComplete</key><real>0.5</real><key>Status</key><string>Downloading</string></dict></array>`)
	if u := view().Requested[0]; u.State != mdm.UpdateDownloading || u.Percent != 50 {
		t.Fatalf("downloading: %+v", u)
	}
	rows, _ := ts.st.ListAuditEvents(ctx, "", op.Username, "", 50)
	audit, _ := json.Marshal(rows)
	if !bytes.Contains(audit, []byte(key)) || !bytes.Contains(audit, []byte("InstallASAP")) {
		t.Fatal("the audit log does not say which update was sent and how")
	}
	// Followed: asked again after a while, once, until it is settled.
	mdmTestExec(t, `UPDATE mdm_commands SET created_at = created_at - interval '5 hours' WHERE udid = $1 AND request_type = 'DeviceInformation'`, udid)
	pending := func() int { d, _ := ts.st.GetMDMDevice(ctx, udid); return d.PendingCommands }
	ts.s.mdmFollowUpdates(ctx)
	ts.s.mdmFollowUpdates(ctx)
	if n := pending(); n != 3 {
		t.Fatalf("%d questions queued by two passes, want 3", n)
	}
	answer(mdm.CmdDeviceInformation, `<key>QueryResponses</key><dict><key>OSVersion</key><string>15.2</string></dict>`)
	if u := view().Requested[0]; u.State != mdm.UpdateInstalled {
		t.Fatalf("installed: %+v", u)
	}
	mdmTestExec(t, `UPDATE mdm_commands SET created_at = created_at - interval '5 hours' WHERE udid = $1 AND request_type = 'DeviceInformation'`, udid)
	if ts.s.mdmFollowUpdates(ctx); pending() != 0 {
		t.Fatal("an installed update is still being followed")
	}

	// macOS 27 has no such commands: refused with the reason, alone or not.
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.1' WHERE udid = $1`, udid)
	for _, body := range []string{install, `{"request_type":"AvailableOSUpdates"}`, `{"request_type":"ScheduleOSUpdateScan"}`} {
		if rec := ts.call(t, op, route, udid, body); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "macOS 27") {
			t.Errorf("macOS 27, %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if v := view(); v.Supported || !strings.Contains(v.Unsupported, "macOS 27") {
		t.Errorf("the console is not told: %+v", v)
	}
	rec := ts.call(t, op, bulk, "", `{"request_type":"AvailableOSUpdates","udids":["`+udid+`","`+mdmUDIDB+`"]}`)
	var got mdmBulkResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Queued != 1 || got.Failed != 1 || !strings.Contains(got.Results[0].Error, "macOS 27") {
		t.Errorf("several Macs, one on 27: %s", rec.Body)
	}
}

const (
	mdmTestUserA = "4F1E2D3C-5B6A-4798-8A9B-0C1D2E3F4A5B"
	mdmTestUserB = "5A1E2D3C-5B6A-4798-8A9B-0C1D2E3F4A5B"
)

func userTokenPlist(udid, userID, short string) string {
	return checkinPlist("TokenUpdate", udid, `<key>Topic</key><string>`+mdmTestTopic+`</string><key>Token</key><data>AQIDBA==</data><key>PushMagic</key><string>USERMAGIC</string>
<key>UserID</key><string>`+userID+`</string><key>UserShortName</key><string>`+short+`</string><key>UserLongName</key><string>Jane &lt;b&gt;Doe</string>`)
}

func TestMDMUserChannel(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid, route = mdmUDIDA, "POST /api/mdm/devices/{id}/commands"
	mac, other := ts.enrolled(t, udid), ts.enrolled(t, mdmUDIDB)
	mac.drain(t, ts, "none")
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	userReport := func(m *fakeMac, udid, user, status, uuid, extra string) (int, string, string, map[string]any) {
		t.Helper()
		rec := m.send(t, ts, "/mdm/connect", reportPlist(udid, status, uuid, `<key>UserID</key><string>`+user+`</string>`+extra))
		if rec.Code != http.StatusOK {
			return rec.Code, "", "", nil
		}
		u, rt, cmd := commandIn(t, rec)
		return rec.Code, u, rt, cmd
	}
	users := func() []store.MDMUser { u, _ := ts.st.ListMDMUsers(ctx, udid); return u }

	// A network account wants its password checked: declined with 410.
	if rec := mac.send(t, ts, "/mdm/checkin", checkinPlist("UserAuthenticate", udid, `<key>UserID</key><string>`+mdmTestUserA+`</string>`)); rec.Code != http.StatusGone {
		t.Fatalf("UserAuthenticate: %d", rec.Code)
	}
	// A user nobody registered, and one registered by another Mac.
	if code, _, _, _ := userReport(mac, udid, mdmTestUserA, "Idle", "", ""); code != http.StatusBadRequest {
		t.Fatalf("a report for an unknown user: %d", code)
	}
	if rec := other.send(t, ts, "/mdm/checkin", userTokenPlist(udid, mdmTestUserA, "evil")); rec.Code != http.StatusUnauthorized || len(users()) != 0 {
		t.Fatalf("another Mac opened a user channel here: %d", rec.Code)
	}
	before, _ := ts.st.GetMDMDevice(ctx, udid)
	if rec := mac.send(t, ts, "/mdm/checkin", userTokenPlist(udid, mdmTestUserA, "jdoe")); rec.Code != http.StatusOK {
		t.Fatalf("user TokenUpdate: %d %s", rec.Code, rec.Body)
	}
	after, _ := ts.st.GetMDMDevice(ctx, udid)
	if !bytes.Equal(before.PushToken, after.PushToken) || after.PushMagic != "MAGIC" {
		t.Fatal("a user's token replaced the Mac's own")
	}
	if u := users(); len(u) != 1 || u[0].ShortName != "jdoe" || u[0].PushMagic != "USERMAGIC" {
		t.Fatalf("users: %+v", u)
	}

	// A profile for the user goes out on the user's channel only.
	data := mdmTestProfile("U1", "pw")
	p := store.MDMProfile{ID: idgen.New("mdmp-"), Name: "Wi-Fi", Identifier: "com.example.wifi", Content: data, SHA256: profileSHA256(data)}
	if err := ts.st.CreateMDMProfile(ctx, p, "U1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ts.st.DeleteMDMProfile(context.Background(), p.ID, "test") })
	body := `{"request_type":"InstallProfile","profile_id":"` + p.ID + `","user_id":"` + mdmTestUserA + `"}`
	if rec := ts.call(t, op, route, udid, body); rec.Code != http.StatusOK {
		t.Fatalf("install for a user: %d %s", rec.Code, rec.Body)
	}
	for name, c := range map[string]struct {
		body string
		code int
	}{
		"an unknown user":   {strings.Replace(body, mdmTestUserA, mdmTestUserB, 1), 404},
		"restart":           {`{"request_type":"RestartDevice","user_id":"` + mdmTestUserA + `"}`, 400},
		"erase":             {`{"request_type":"EraseDevice","confirm":"C02TESTSERIAL","user_id":"` + mdmTestUserA + `"}`, 400},
		"device facts":      {`{"request_type":"DeviceInformation","user_id":"` + mdmTestUserA + `"}`, 400},
		"another Mac's way": {`{"request_type":"ProfileList","user_id":"../x"}`, 404},
	} {
		if rec := ts.call(t, op, route, udid, c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.code)
		}
	}
	if uuid, _ := mac.drain(t, ts, mdm.CmdInstallProfile); uuid != "" {
		t.Fatal("the Mac's own channel was given a user's profile")
	}
	_, first, rt, _ := userReport(mac, udid, mdmTestUserA, "Idle", "", "")
	if rt != mdm.CmdProfileList {
		t.Fatalf("first on the user channel: %q", rt)
	}
	_, uuid, rt, cmd := userReport(mac, udid, mdmTestUserA, "Acknowledged", first, `<key>ProfileList</key><array/>`)
	if rt != mdm.CmdInstallProfile || !bytes.Equal(cmd["Payload"].([]byte), data) {
		t.Fatalf("the user's profile: %q", rt)
	}
	// Neither the Mac's channel, another Mac nor another user can answer it.
	mac.send(t, ts, "/mdm/connect", reportPlist(udid, "Error", uuid, ""))
	other.send(t, ts, "/mdm/connect", reportPlist(mdmUDIDB, "Error", uuid, ""))
	if code, _, _, _ := userReport(other, udid, mdmTestUserA, "Error", uuid, ""); code != http.StatusUnauthorized {
		t.Fatalf("another Mac answered for this one's user: %d", code)
	}
	if c, _ := ts.st.GetMDMCommand(ctx, uuid); c.State != mdm.StateSent || c.UserID != mdmTestUserA {
		t.Fatalf("answered from elsewhere: %+v", c)
	}
	_, uuid, rt, _ = userReport(mac, udid, mdmTestUserA, "Acknowledged", uuid, "")
	if rt != mdm.CmdProfileList {
		t.Fatalf("the user's profiles are asked for after a change, got %q", rt)
	}
	userReport(mac, udid, mdmTestUserA, "Acknowledged", uuid, `<key>ProfileList</key><array><dict><key>PayloadIdentifier</key><string>com.example.wifi</string><key>PayloadUUID</key><string>U1</string></dict></array>`)
	dev, _ := ts.st.GetMDMDevice(ctx, udid)
	if u := users()[0]; !bytes.Contains(u.Profiles, []byte("com.example.wifi")) || bytes.Contains(dev.Profiles, []byte("com.example.wifi")) {
		t.Fatalf("user %s, Mac %s", u.Profiles, dev.Profiles)
	}
	macs, _ := ts.st.MDMProfileDevices(ctx, p.ID, p.Identifier)
	for _, m := range macs {
		if m.Installed || m.RequestType != "" {
			t.Fatalf("a user's profile counts as the Mac's: %+v", m)
		}
	}

	// Bounded, and gone with the user, then with the enrollment.
	for i := 0; i < mdmMaxUsers+3; i++ {
		mac.send(t, ts, "/mdm/checkin", userTokenPlist(udid, fmt.Sprintf("00000000-0000-4000-8000-%012d", i), "u"))
	}
	if n := len(users()); n != mdmMaxUsers {
		t.Fatalf("%d users registered, want at most %d", n, mdmMaxUsers)
	}
	if rec := mac.send(t, ts, "/mdm/checkin", checkinPlist("CheckOut", udid, `<key>UserID</key><string>`+mdmTestUserA+`</string>`)); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	if dev, _ = ts.st.GetMDMDevice(ctx, udid); !dev.Enrolled || len(users()) != mdmMaxUsers-1 {
		t.Fatal("a user leaving unenrolled the Mac, or did not leave")
	}
	mac.send(t, ts, "/mdm/checkin", checkinPlist("CheckOut", udid, ""))
	if len(users()) != 0 {
		t.Fatal("users outlived the enrollment")
	}
}

func TestMDMCARotation(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const rotate, retire = "POST /api/mdm/ca/rotate", "POST /api/mdm/ca/retire"
	admin := ts.user(t, nil, auth.PermSettingsManage, auth.PermIntegrationsManage, auth.PermFleetRead)
	moves, stays := ts.enrolled(t, mdmUDIDA), ts.enrolled(t, mdmUDIDB)
	mdmTestExec(t, `UPDATE mdm_identities SET ca = ''`) // issued by a release that did not record it
	unused := ts.enroll(t, ts.mintToken(t, 1), mdmUDIDC)
	idle := func(m *fakeMac) int {
		return m.send(t, ts, "/mdm/connect", reportPlist(m.udid, "Idle", "", "")).Code
	}
	settings := func() mdmSettingsResponse {
		t.Helper()
		var v mdmSettingsResponse
		rec := ts.call(t, admin, "GET /api/mdm/settings", "", "")
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %v", rec.Code, err)
		}
		return v
	}
	cfg0, _ := ts.st.GetMDMConfig(ctx)
	if rec := ts.call(t, admin, retire, "", `{"cut_off":0}`); rec.Code != http.StatusConflict {
		t.Fatalf("retiring with nothing to retire: %d", rec.Code)
	}
	if rec := ts.call(t, ts.user(t, nil, auth.PermSettingsManage), rotate, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("rotated without integrations.manage: %d", rec.Code)
	}
	if rec := ts.call(t, admin, rotate, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	v := settings()
	if v.Rotation == nil || v.Rotation.Remaining != 2 || len(v.Rotation.Macs) != 2 || v.Rotation.UnusedProfiles != 1 || v.CA.Fingerprint == v.Rotation.Old.Fingerprint {
		t.Fatalf("after rotating: %+v", v.Rotation)
	}
	if rec := ts.call(t, admin, rotate, "", ""); rec.Code != http.StatusConflict {
		t.Fatalf("rotated twice, which would drop a CA in use: %d", rec.Code)
	}
	// Somebody saving a page loaded before must not put the old CA back.
	if err := ts.st.SaveMDMConfig(ctx, *cfg0); err == nil {
		t.Fatal("a stale save replaced the new CA")
	}
	// Both CAs are trusted; a new enrollment uses the new one.
	if idle(moves) != http.StatusOK || idle(stays) != http.StatusOK {
		t.Fatal("rotating cut a Mac off")
	}
	token := ts.mintToken(t, 1)
	fresh := ts.enroll(t, token, mdmUDIDC)
	id, _ := ts.st.GetMDMIdentity(ctx, mdm.SerialHex(fresh.cert))
	if id.CA != v.CA.Fingerprint {
		t.Fatal("a new enrollment came from the old CA")
	}

	// The renewal loop moves the Macs over, though none is about to expire.
	moves.drain(t, ts, "none")
	ts.s.mdmRenewDue(ctx)
	ts.s.mdmRenewDue(ctx)
	uuid, cmd := moves.drain(t, ts, mdm.CmdInstallProfile)
	if uuid == "" {
		t.Fatal("no renewal was sent")
	}
	renewed := renewedMac(t, moves, cmd)
	if rec := stays.send(t, ts, "/mdm/checkin", tokenUpdatePlist(mdmUDIDA)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("another Mac spoke for the one being moved: %d", rec.Code)
	}
	renewed.send(t, ts, "/mdm/checkin", tokenUpdatePlist(mdmUDIDA))
	if v = settings(); v.Rotation.Remaining != 1 || v.Rotation.Macs[0].UDID != mdmUDIDB {
		t.Fatalf("after one Mac moved: %+v", v.Rotation)
	}
	cmds, _ := ts.st.ListMDMCommands(ctx, mdmUDIDA, 100)
	n := 0
	for _, c := range cmds {
		if c.RequestType == mdm.CmdRenewIdentity {
			n++
		}
	}
	if ts.s.mdmRenewDue(ctx); n != 1 {
		t.Fatalf("%d renewals for one Mac", n)
	}

	// Retiring names what it cuts off, or does nothing.
	stays.send(t, ts, "/mdm/checkin", checkinPlist("SetBootstrapToken", mdmUDIDB, bootstrapKey("x")))
	for body, code := range map[string]int{`{}`: 400, `{"cut_off":0}`: 409, `{"cut_off":2}`: 409, `{"cut_off":-1}`: 409} {
		if rec := ts.call(t, admin, retire, "", body); rec.Code != code || !strings.Contains(rec.Body.String(), "cuts off 1 Mac") {
			t.Errorf("retire %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	cfg, _ := ts.st.GetMDMConfig(ctx)
	if n, ok, err := ts.st.RetireMDMCA(ctx, cfg.OldCACertPEM, v.Rotation.Old.Fingerprint, 0, "t"); ok || n != 1 || err != nil {
		t.Fatalf("the store retired it with the wrong count: %d %v %v", n, ok, err)
	}
	if idle(stays) != http.StatusOK || settings().Rotation == nil {
		t.Fatal("a refused retirement changed something")
	}
	if rec := ts.call(t, admin, retire, "", `{"cut_off":1}`); rec.Code != http.StatusOK {
		t.Fatalf("retire: %d %s", rec.Code, rec.Body)
	}
	if settings().Rotation != nil || idle(renewed) != http.StatusOK {
		t.Fatal("the Mac that moved is cut off, or the old CA is still there")
	}
	if idle(stays) != http.StatusUnauthorized || idle(moves) != http.StatusUnauthorized {
		t.Fatal("an identity from the retired CA still works")
	}
	if rec := unused.send(t, ts, "/mdm/checkin", authenticatePlist(mdmUDIDC, mdmTestTopic)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a profile from the retired CA still enrolls: %d", rec.Code)
	}
	dev, _ := ts.st.GetMDMDevice(ctx, mdmUDIDB)
	if dev.Enrolled || !dev.CutOff || dev.BootstrapTokenSince != nil || dev.PendingCommands != 0 {
		t.Fatalf("the Mac left behind: %+v", dev)
	}
	// It can come back with a new link.
	again := ts.enrolled(t, mdmUDIDB)
	if dev, _ = ts.st.GetMDMDevice(ctx, mdmUDIDB); !dev.Enrolled || dev.CutOff || idle(again) != http.StatusOK {
		t.Fatalf("enrolling again: %+v", dev)
	}
}

// A Mac that took a command, never confirmed it and enrolls again is a new
// enrollment: what the one before left open must not reach it.
func TestMDMNewEnrollmentDoesNotGetTheOldCommands(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid = mdmUDIDA
	for name, checksOut := range map[string]bool{"erased": false, "removed its enrollment first": true} {
		t.Run(name, func(t *testing.T) {
			_, _ = ts.st.DeleteMDMDevice(ctx, udid)
			mac := ts.enrolled(t, udid)
			mac.drain(t, ts, "")
			var open []string
			for _, rt := range []string{mdm.CmdEraseDevice, mdm.CmdRestartDevice} {
				uuid, pin := mdm.NewCommandUUID(), ""
				if rt == mdm.CmdEraseDevice {
					pin = "123456"
				}
				payload, err := mdm.BuildCommand(uuid, rt, mdm.CommandParams{}, pin)
				if err != nil {
					t.Fatal(err)
				}
				if err := ts.st.EnqueueMDMCommand(ctx, store.MDMCommand{UUID: uuid, UDID: udid, RequestType: rt, Payload: payload, RequestedBy: "test"}); err != nil {
					t.Fatal(err)
				}
				open = append(open, uuid)
			}
			// The Mac takes the erase and is gone before it says so.
			if got, _ := mac.drain(t, ts, mdm.CmdEraseDevice); got != open[0] {
				t.Fatalf("delivered %q, want the erase", got)
			}
			if checksOut {
				if rec := mac.send(t, ts, "/mdm/checkin", checkinPlist("CheckOut", udid, "")); rec.Code != http.StatusOK {
					t.Fatal(rec.Code)
				}
			} else {
				// An erased Mac says nothing. With its old identity expired it
				// may enroll again without being forgotten first.
				mdmTestExec(t, `UPDATE mdm_identities SET not_after = now() - interval '1 day' WHERE udid = $1`, udid)
			}
			again := ts.enrolled(t, udid)
			for _, rt := range []string{mdm.CmdEraseDevice, mdm.CmdRestartDevice} {
				if got, _ := again.drain(t, ts, rt); got != "" {
					t.Errorf("the new enrollment was handed the old %s", rt)
				}
			}
			for _, id := range open {
				if c, err := ts.st.GetMDMCommand(ctx, id); err != nil || c == nil || c.State != mdm.StateCancelled {
					t.Errorf("%s: %+v %v, want cancelled", id, c, err)
				}
			}
		})
	}
}
