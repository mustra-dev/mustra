package mdm

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestUpdatesSupported(t *testing.T) {
	for v, ok := range map[string]bool{"11.0": true, "12.7.6": true, "26": true, "26.4.1": true, "27.0": false, "27.3": false, "30.1": false,
		"10.15.7": false, "": false, "beta": false, "-12": false, "999999999999999999999": false} {
		if err := UpdatesSupported(v); (err == nil) != ok {
			t.Errorf("%q: %v", v, err)
		}
	}
}

func TestScheduleOSUpdateCommand(t *testing.T) {
	good := CommandParams{ProductKey: "MSU_UPDATE_1", InstallAction: ActionInstallLater, MaxUserDeferrals: 3}
	b, err := BuildCommand("U", CmdScheduleOSUpdate, good, "")
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Command struct {
			RequestType string
			Updates     []map[string]any
		}
	}
	if err := Decode(b, &env); err != nil {
		t.Fatal(err)
	}
	u := env.Command.Updates
	if env.Command.RequestType != "ScheduleOSUpdate" || len(u) != 1 || u[0]["ProductKey"] != "MSU_UPDATE_1" || u[0]["InstallAction"] != "InstallLater" || fmt.Sprint(u[0]["MaxUserDeferrals"]) != "3" {
		t.Fatalf("%s", b)
	}
	for name, p := range map[string]CommandParams{
		"no product":             {InstallAction: ActionInstallASAP},
		"control characters":     {ProductKey: "a\nb", InstallAction: ActionInstallASAP},
		"too long":               {ProductKey: strings.Repeat("a", 300), InstallAction: ActionInstallASAP},
		"no action":              {ProductKey: "x"},
		"Default":                {ProductKey: "x", InstallAction: "Default"},
		"deferrals of a restart": {ProductKey: "x", InstallAction: ActionInstallForceRestart, MaxUserDeferrals: 2},
		"negative deferrals":     {ProductKey: "x", InstallAction: ActionInstallLater, MaxUserDeferrals: -1},
		"many deferrals":         {ProductKey: "x", InstallAction: ActionInstallLater, MaxUserDeferrals: 31},
		"for a user":             {ProductKey: "x", InstallAction: ActionInstallLater, UserID: "4F1E2D3C-5B6A"},
	} {
		if _, err := BuildCommand("U", CmdScheduleOSUpdate, p, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (CommandParams{ProductKey: "x"}).Validate(CmdRestartDevice); err == nil {
		t.Error("a restart took a product key")
	}
	major := AvailableUpdate{Major: true}
	if good.CheckUpdate(major, "14.1") == nil || good.CheckUpdate(AvailableUpdate{}, "11.7") == nil || good.CheckUpdate(AvailableUpdate{}, "12.0") != nil {
		t.Error("postponement limits")
	}
}

// What goes to one user is an allow-list too: anything else is about the
// whole Mac.
func TestUserCommandsAreAnAllowList(t *testing.T) {
	want := map[string]bool{CmdProfileList: true, CmdInstallProfile: true, CmdRemoveProfile: true}
	for _, c := range Commands {
		if c.User != want[c.RequestType] {
			t.Errorf("%s: user = %v", c.RequestType, c.User)
		}
	}
	if err := (CommandParams{UserID: "4F1E2D3C-5B6A"}).Validate(CmdEraseDevice); err == nil {
		t.Error("an erase was addressed to a user")
	}
}

func TestUpdateProgress(t *testing.T) {
	sent := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	before, after := sent.Add(-time.Hour), sent.Add(time.Hour)
	params := json.RawMessage(`{"product_key":"P","install_action":"InstallASAP","update_version":"26.0","update_is_os":true}`)
	app := json.RawMessage(`{"product_key":"P","update_version":"26.0"}`)
	listed, other := json.RawMessage(`[{"ProductKey":"P"}]`), json.RawMessage(`[{"ProductKey":"Q"}]`)
	for _, c := range []struct {
		name  string
		a     UpdateAttempt
		r     UpdateReports
		state string
	}{
		{"queued", UpdateAttempt{Params: params, State: StateQueued}, UpdateReports{}, UpdateWaiting},
		{"cancelled", UpdateAttempt{Params: params, State: StateCancelled}, UpdateReports{}, UpdateCancelled},
		{"refused", UpdateAttempt{Params: params, State: StateError, SentAt: &sent, ErrorChain: json.RawMessage(`[{"code":1,"description":"no"}]`)}, UpdateReports{}, UpdateFailed},
		{"acknowledged is not installed", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent}, UpdateReports{OSVersion: "15.1", DeviceInfoAt: &after}, UpdateAccepted},
		{"error inside an acknowledgement", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent,
			Result: json.RawMessage(`[{"ProductKey":"P","InstallAction":"Error","Status":"Idle","ErrorChain":[{"LocalizedDescription":"no bootstrap token"}]}]`)}, UpdateReports{}, UpdateFailed},
		{"no space", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent,
			Result: json.RawMessage(`[{"ProductKey":"P","InstallAction":"InstallASAP","Status":"InstallInsufficientSpace"}]`)}, UpdateReports{}, UpdateFailed},
		{"another update's error", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent,
			Result: json.RawMessage(`[{"ProductKey":"Q","InstallAction":"Error"}]`)}, UpdateReports{}, UpdateAccepted},
		{"downloading", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent},
			UpdateReports{StatusAt: &after, Status: json.RawMessage(`[{"ProductKey":"P","Status":"Downloading","DownloadPercentComplete":0.42,"IsDownloaded":false}]`)}, UpdateDownloading},
		{"downloaded", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent},
			UpdateReports{StatusAt: &after, Status: json.RawMessage(`[{"ProductKey":"P","Status":"Idle","IsDownloaded":true}]`)}, UpdateDownloaded},
		{"a status from before", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent},
			UpdateReports{StatusAt: &before, Status: json.RawMessage(`[{"ProductKey":"P","Status":"Installing"}]`)}, UpdateAccepted},
		{"still offered", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent}, UpdateReports{AvailableAt: &after, Available: listed}, UpdateAccepted},
		{"no longer offered", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent}, UpdateReports{AvailableAt: &after, Available: other}, UpdateGone},
		{"installed", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent}, UpdateReports{OSVersion: "26.0.0", DeviceInfoAt: &after}, UpdateAccepted},
		{"installed, version written shorter", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent}, UpdateReports{OSVersion: "26", DeviceInfoAt: &after}, UpdateInstalled},
		{"restarted without answering", UpdateAttempt{Params: params, State: StateError, SentAt: &sent}, UpdateReports{OSVersion: "26.0", DeviceInfoAt: &after}, UpdateInstalled},
		{"version known from before", UpdateAttempt{Params: params, State: StateAcknowledged, SentAt: &sent}, UpdateReports{OSVersion: "26.0", DeviceInfoAt: &before}, UpdateAccepted},
		{"Safari with macOS's version", UpdateAttempt{Params: app, State: StateAcknowledged, SentAt: &sent}, UpdateReports{OSVersion: "26.0", DeviceInfoAt: &after}, UpdateAccepted},
	} {
		if got := ProgressOf(c.a, c.r); got.State != c.state {
			t.Errorf("%s: %+v, want %s", c.name, got, c.state)
		}
	}
}

func TestCheckinBootstrapTokenAndUsers(t *testing.T) {
	msg := func(typ, extra string) string {
		return `<plist version="1.0"><dict><key>MessageType</key><string>` + typ + `</string>` + extra + `</dict></plist>`
	}
	const udid, user = `<key>UDID</key><string>0000FE00-1234</string>`, `<key>UserID</key><string>4F1E2D3C-5B6A-4798</string>`
	const push = `<key>Token</key><data>3q2+7w==</data><key>PushMagic</key><string>M</string>`
	for _, body := range []string{
		msg("SetBootstrapToken", udid+`<key>BootstrapToken</key><data>3q2+7w==</data>`),
		msg("SetBootstrapToken", udid), msg("GetBootstrapToken", udid), msg("GetBootstrapToken", ""),
		msg("TokenUpdate", udid+user+push), msg("CheckOut", udid+user),
	} {
		if _, err := ParseCheckin([]byte(body)); err != nil {
			t.Errorf("%s: %v", body, err)
		}
	}
	for _, body := range []string{msg("GetBootstrapToken", udid+user), msg("SetBootstrapToken", udid+user), msg("Authenticate", udid+user),
		msg("TokenUpdate", udid+push+`<key>EnrollmentID</key><string>E</string>`), msg("TokenUpdate", udid+push+`<key>EnrollmentUserID</key><string>E</string>`)} {
		if _, err := ParseCheckin([]byte(body)); !errors.Is(err, ErrUserChannel) {
			t.Errorf("%s: %v", body, err)
		}
	}
	for _, body := range []string{msg("GetBootstrapToken", `<key>UDID</key><string>../x</string>`), msg("TokenUpdate", udid+push+`<key>UserID</key><string>../../etc/x</string>`),
		msg("TokenUpdate", udid+user), msg("SetBootstrapToken", udid+`<key>BootstrapToken</key><data>`+strings.Repeat("AAAA", 6000)+`</data>`)} {
		if _, err := ParseCheckin([]byte(body)); err == nil {
			t.Errorf("accepted %.200s", body)
		}
	}
}

func FuzzParseCheckin(f *testing.F) {
	f.Add([]byte(authenticateXML))
	f.Add([]byte(tokenUpdateXML))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := ParseCheckin(b); err == nil {
			if m.UDID != "" && !ValidUDID(m.UDID) || m.UserID != "" && !ValidUserID(m.UserID) || len(m.BootstrapToken) > MaxBootstrapTokenBytes {
				t.Fatalf("let through %+v", m)
			}
		}
		_, _ = ParseReport(b)
	})
}

// A Mac's answers about updates, whatever it sends in them.
func FuzzUpdateReports(f *testing.F) {
	f.Add([]byte(`[{"ProductKey":"P","Version":"15.2","DownloadSize":1e300,"IsMajorOSUpdate":"yes"}]`))
	f.Add([]byte(`[{"ProductKey":"P","Status":"Downloading","DownloadPercentComplete":-4,"DeferralsRemaining":1e99,"ErrorChain":[1,{}]}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if l := ParseAvailableUpdates(b); len(l) > maxUpdates {
			t.Fatal(len(l))
		}
		sent := time.Unix(1, 0)
		now := time.Unix(2, 0)
		p := ProgressOf(UpdateAttempt{Params: json.RawMessage(`{"product_key":"P"}`), State: StateAcknowledged, SentAt: &sent, Result: b, ErrorChain: b},
			UpdateReports{Available: b, AvailableAt: &now, Status: b, StatusAt: &now, DeviceInfoAt: &now})
		if p.State == "" || p.Percent < 0 || p.Percent > 100 {
			t.Fatalf("%+v", p)
		}
	})
}
