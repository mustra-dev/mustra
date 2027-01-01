package agent

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestFeatureHolds(t *testing.T) {
	readings := []holdReading{
		{"UNV", "0", "52796844", "Other"}, // no version
		{"NI22H2", "0", "11111111", "Driver"},
		{"GE25H2", "0", "None", ""},
		{"GE24H2", "0", "52796844,56318982;52796844", "Other"},
		{"BR26H2", "2", "", ""},
	}
	want := []proto.FeatureHold{{Version: "24H2", IDs: []string{"52796844", "56318982"}, Reason: "Other"}, {Version: "25H2"}}
	if got := featureHolds("0", readings, "23H2"); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	for _, gwx := range []string{"2", "", "1"} {
		if got := featureHolds(gwx, readings, "23H2"); got != nil {
			t.Errorf("GStatus %q: %+v", gwx, got)
		}
	}
	if got := featureHolds("0", readings, "25H2"); got != nil {
		t.Errorf("holds from versions it already runs: %+v", got)
	}
}

func TestWindowsInstallFailures(t *testing.T) {
	const title = "Feature update to Windows 11, version 25H2: again, error 0xZZ"
	for line, want := range map[string]string{
		"installed " + title + ": result code 4, reboot required: False, error 0xC1900208": "Could not install " + title + ": an installed application or driver blocks the upgrade (0xC1900208).",
		"not downloaded: KB1, error 0x80246007":                                            "Could not install KB1: the update was not downloaded (0x80246007).",
		"installed KB1: result code 4, reboot required: False, error 0x8000FFFF":           "Could not install KB1: Windows gave no reason mustra knows (0x8000FFFF).",
		"installed KB1: result code 2, reboot required: False":                             "",
		"installed KB1: result code 4, reboot required: False, error 0x00000000":           "Could not install KB1: Windows gave no error code.",
		"not downloaded: KB1": "Could not install KB1: Windows gave no error code.",
		"KB1, error 0x1":      "",
	} {
		got := ""
		if title, code, ok := windowsFailure(line); ok {
			got = describeWindowsFailure(title, code)
		}
		if got != want {
			t.Errorf("%s\n got %q\nwant %q", line, got, want)
		}
	}
	// The reason at the end must not make a failure read as installed.
	if _, ok := parseWindowsInstalled("installed KB1: result code 4, reboot required: False, error 0x80070002"); ok {
		t.Error("a failure was read as installed")
	}
}

// The document is the example of Microsoft's SetupDiag page, shortened.
const setupDiagSample = `<?xml version="1.0" encoding="utf-16"?>
<SetupDiag xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns="https://learn.microsoft.com/windows/deployment/upgrade/setupdiag">
  <Version>1.7.0.0</Version>
  <ProfileName>FindSPFatalError</ProfileName>
  <SystemInfo><MachineName>Offline</MachineName><BiosVersion /></SystemInfo>
  <FailureData>
Error: SetupDiag reports Fatal Error.
Error: 0x00000057</FailureData>
  <FailureData>LogEntry: x</FailureData>
  <FailureDetails>Err = 0x00000057, LastOperation = Gather data, scope: EVERYTHING, LastPhase = Downlevel</FailureDetails>
</SetupDiag>`

func TestSetupDiagResults(t *testing.T) {
	const want = "Windows' own diagnosis (SetupDiag): FindSPFatalError: Err = 0x00000057, LastOperation = Gather data, scope: EVERYTHING, LastPhase = Downlevel"
	le := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(setupDiagSample)) {
		le = binary.LittleEndian.AppendUint16(le, u)
	}
	for name, raw := range map[string][]byte{"UTF-8": []byte(setupDiagSample), "with a mark": []byte("\xEF\xBB\xBF" + setupDiagSample), "UTF-16": le} {
		if got := parseSetupDiag(raw); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	noDetails := strings.Replace(setupDiagSample, "<FailureDetails>", "<Other>", 1)
	noDetails = strings.Replace(noDetails, "</FailureDetails>", "</Other><Remediation>Update the driver.</Remediation>", 1)
	if got := parseSetupDiag([]byte(noDetails)); got != "Windows' own diagnosis (SetupDiag): FindSPFatalError: Error: SetupDiag reports Fatal Error. Error: 0x00000057\nUpdate the driver." {
		t.Errorf("%q", got)
	}
	for _, raw := range []string{"", "\xFF\xFE", "\xFF\xFEa", "<SetupDiag/>", "<SetupDiag>", "nothing", strings.Repeat("a", maxSetupDiag+1)} {
		if got := parseSetupDiag([]byte(raw)); got != "" {
			t.Errorf("%.20q: %q", raw, got)
		}
	}
	long := parseSetupDiag([]byte("<SetupDiag><FailureDetails>" + strings.Repeat("é", 5000) + "</FailureDetails></SetupDiag>"))
	if len(long) > 500 {
		t.Errorf("%d bytes", len(long))
	}
}

func FuzzSetupDiag(f *testing.F) {
	f.Add([]byte(setupDiagSample))
	f.Add([]byte("\xFE\xFF\x00<"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if out := parseSetupDiag(raw); len(out) > 5000 {
			t.Errorf("%d bytes", len(out))
		}
	})
}

func TestRolledBackUpgradeIsNotInstalled(t *testing.T) {
	const feature = "Feature update to Windows 11, version 25H2"
	saved := time.Now().Add(-time.Hour)
	diagnosis := func(since time.Time) string {
		if !since.Equal(saved) {
			t.Error("asked for another attempt")
		}
		return "because"
	}
	setListedUntilRestart(t, "windows")
	v := patchVerification{Names: []string{feature, "KB1"}}
	for _, c := range []struct {
		name, running string
		after         []proto.PatchInfo
		ok            bool
		want          string
	}{
		{"no longer offered", "24H2", nil, false, "Windows was rolled back and still runs 24H2: " + feature + "\nbecause"},
		{"offered again", "24H2", []proto.PatchInfo{{Name: feature}}, false, "After the restart, 1 of 2 update(s) are still pending: " + feature +
			"\nWindows was rolled back and still runs 24H2: " + feature + "\nbecause"},
		{"done", "25H2", nil, true, "Verified after the restart: all 2 update(s) are installed."},
		{"past it", "26H1", nil, true, "Verified after the restart: all 2 update(s) are installed."},
		{"version unknown", "", nil, true, "Verified after the restart: all 2 update(s) are installed."},
		{"offered with its restart flag", "24H2", []proto.PatchInfo{{Name: feature, RestartRequired: true}}, false, "Windows was rolled back and still runs 24H2: " + feature + "\nbecause"},
	} {
		res, _ := patchVerificationResult(v, c.after)
		addUpgradeFailure(&res, v.Names, c.running, saved, diagnosis)
		if res.OK != c.ok || res.RebootRequired || res.Detail != c.want {
			t.Errorf("%s: %v %q", c.name, res.OK, res.Detail)
		}
	}
}
