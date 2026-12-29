package mdm

import (
	"strings"
	"testing"
)

func wifiVersion(uuid, password, extra string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string><key>PayloadIdentifier</key><string>com.example.wifi</string>
<key>PayloadUUID</key><string>` + uuid + `</string><key>PayloadContent</key><array>
<dict><key>PayloadType</key><string>com.apple.wifi.managed</string><key>PayloadIdentifier</key><string>com.example.wifi.1</string>
<key>PayloadUUID</key><string>P-` + uuid + `</string><key>SSID_STR</key><string>Office</string><key>Password</key><string>` + password + `</string></dict>` + extra + `
</array></dict></plist>`)
}

// The history names what changed and never the value of it, secret or not.
func TestProfileChangesNameSettingsNotValues(t *testing.T) {
	root := `<dict><key>PayloadType</key><string>com.apple.security.root</string><key>PayloadIdentifier</key><string>com.example.root</string><key>PayloadContent</key><data>c2VjcmV0LWNlcnQ=</data></dict>`
	got, err := ProfileChanges(wifiVersion("A", "old-hunter2", ""), wifiVersion("B", "new-hunter3", root))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"com.apple.wifi.managed: changed Password", "Added payload com.apple.security.root"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("changes %q, want %q", got, want)
	}
	back, _ := ProfileChanges(wifiVersion("B", "new-hunter3", root), wifiVersion("A", "new-hunter3", ""))
	if strings.Join(back, "|") != "Removed payload com.apple.security.root" {
		t.Fatalf("removal: %q", back)
	}
	// A new UUID alone, which every export makes, is not a change of setting.
	same, _ := ProfileChanges(wifiVersion("A", "x", ""), wifiVersion("B", "x", ""))
	if strings.Join(same, "|") != "No setting changed" {
		t.Fatalf("same settings: %q", same)
	}
}

// Several Macs at once is an allow-list: reading and profiles, nothing else.
func TestBulkCommandsAreAnAllowList(t *testing.T) {
	want := map[string]bool{CmdDeviceInformation: true, CmdSecurityInfo: true, CmdInstalledApplicationList: true, CmdProfileList: true,
		CmdInstallProfile: true, CmdRemoveProfile: true,
		CmdScanOSUpdates: true, CmdAvailableOSUpdates: true, CmdOSUpdateStatus: true}
	for _, c := range Commands {
		if c.Bulk != want[c.RequestType] {
			t.Errorf("%s: bulk = %v, want %v", c.RequestType, c.Bulk, want[c.RequestType])
		}
	}
}

// A library profile under the enrollment profile's identifier would
// replace the enrollment when installed.
func TestParseProfileRefusesTheEnrollmentIdentifier(t *testing.T) {
	p := strings.Replace(string(wifiVersion("A", "x", "")), "<string>com.example.wifi</string>", "<string>"+EnrollmentIdentifier+"</string>", 1)
	if _, err := ParseProfile([]byte(p)); err == nil {
		t.Fatal("accepted")
	}
}
