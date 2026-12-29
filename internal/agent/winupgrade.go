package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Why Windows does not offer a new version, or could not move to it.
//
// Sources (Microsoft Learn):
//   - Safeguard holds, and the registry values that say one is in effect:
//     https://learn.microsoft.com/windows/deployment/update/safeguard-holds
//   - Setup's result and extend codes:
//     https://learn.microsoft.com/troubleshoot/windows-client/setup-upgrade-and-drivers/windows-10-upgrade-error-codes
//   - SetupDiag, which Windows runs itself when an upgrade fails, and where
//     it leaves its answer:
//     https://learn.microsoft.com/windows/deployment/upgrade/setupdiag

// holdReading is one version's entry under
// AppCompatFlags\TargetVersionUpgradeExperienceIndicators.
type holdReading struct {
	Key     string // "GE24H2"
	GStatus string
	BlockID string
	Reason  string
}

var holdVersion = regexp.MustCompile(`(\d{2}H[12])$`)

// featureHolds is the versions Microsoft holds this device back from.
// gwx is GStatus under Appraiser\GWX: 0 while a hold is in effect, 2 while
// none is. The entries of versions the device already runs stay behind, so
// only later ones count.
func featureHolds(gwx string, readings []holdReading, running string) []proto.FeatureHold {
	if strings.TrimSpace(gwx) != "0" {
		return nil
	}
	var out []proto.FeatureHold
	for _, r := range readings {
		m := holdVersion.FindStringSubmatch(r.Key)
		if m == nil || strings.TrimSpace(r.GStatus) != "0" || running != "" && m[1] <= running {
			continue
		}
		h := proto.FeatureHold{Version: m[1], Reason: cutText(strings.TrimSpace(r.Reason), 200)}
		// The ID is eight digits; several are separated by commas.
		var ids []string
		for _, id := range strings.FieldsFunc(r.BlockID, func(c rune) bool { return c < '0' || c > '9' }) {
			if len(id) >= 5 && len(id) <= 12 && len(ids) < 10 && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		h.IDs = ids
		if len(out) < 5 && !slices.ContainsFunc(out, func(x proto.FeatureHold) bool { return x.Version == h.Version }) {
			out = append(out, h)
		}
	}
	slices.SortFunc(out, func(a, b proto.FeatureHold) int { return strings.Compare(a.Version, b.Version) })
	return out
}

func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// setupCodes is what Windows Setup's own result codes mean, in short.
var setupCodes = map[uint32]string{
	0xC1900101: "Setup rolled back, usually because of a driver",
	0xC1900107: "an earlier upgrade is still being cleaned up; restart and try again",
	0xC1900200: "the computer does not meet the requirements of this Windows version",
	0xC1900201: "the computer does not meet the requirements of this Windows version",
	0xC1900202: "the computer does not meet the requirements to download this Windows version",
	0xC1900204: "this edition or language cannot be upgraded in place",
	0xC1900206: "a device or driver blocks the upgrade",
	0xC1900208: "an installed application or driver blocks the upgrade",
	0xC190020A: "recovery is not possible on this computer, so Setup did not start",
	0xC190020C: "not enough free disk space to download the upgrade",
	0xC190020E: "not enough free disk space to install the upgrade",
	0xC1900215: "no Windows image matches this computer",
	0xC1900216: "an earlier upgrade is still being rolled back; restart and try again",
	0xC19001DF: "the disk is full",
	0xC1800118: "WSUS offers the upgrade without the key to decrypt it",
	0x80070002: "a file was not found",
	0x80070005: "access was denied",
	0x80070020: "a file is in use by another program",
	0x80070070: "not enough free disk space",
	0x80240017: "the update does not apply to this computer",
	0x80240020: "Windows needs a signed-in user to finish it",
	0x8024200D: "the download is incomplete; it has to be downloaded again",
	0x80246007: "the update was not downloaded",
	0x80244018: "a proxy refused the download",
	0x80248007: "the update's licence terms could not be read",
}

// windowsFailure reads the install script's lines about an update that did
// not install: "installed <title>: result code 4, reboot required: False,
// error 0xC1900208" and "not downloaded: <title>, error 0x80246007". The
// error is 0 when Windows gave none.
func windowsFailure(line string) (title string, code uint32, ok bool) {
	if _, done := parseWindowsInstalled(line); done {
		return "", 0, false
	}
	if i := strings.LastIndex(line, ", error 0x"); i >= 0 {
		if n, err := strconv.ParseUint(strings.TrimSpace(line[i+len(", error 0x"):]), 16, 32); err == nil {
			line, code = line[:i], uint32(n)
		}
	}
	if t, ok := strings.CutPrefix(line, "not downloaded: "); ok {
		return t, code, true
	}
	t, ok := strings.CutPrefix(line, "installed ")
	i := strings.LastIndex(t, ": result code ")
	if !ok || i < 0 {
		return "", 0, false
	}
	return t[:i], code, true
}

func describeWindowsFailure(title string, code uint32) string {
	if code == 0 {
		return "Could not install " + title + ": Windows gave no error code."
	}
	what := setupCodes[code]
	if what == "" {
		what = "Windows gave no reason mustra knows"
	}
	return fmt.Sprintf("Could not install %s: %s (0x%08X).", title, what, code)
}

// setupDiag is the part of SetupDiagResults.xml that says what went wrong.
type setupDiag struct {
	ProfileName    string   `xml:"ProfileName"`
	FailureData    []string `xml:"FailureData"`
	FailureDetails string   `xml:"FailureDetails"`
	Remediation    []string `xml:"Remediation"`
	SystemInfo     struct {
		Target string `xml:"TargetOSBuildString"`
	} `xml:"SystemInfo"`
}

// maxSetupDiag bounds the file: it is a page of text.
const maxSetupDiag = 1 << 20

// parseSetupDiag turns the file into a few lines for the job's result, or ""
// when it says nothing. Windows writes it as UTF-16 or UTF-8, and declares
// UTF-16 in both.
func parseSetupDiag(raw []byte) string {
	if len(raw) > maxSetupDiag {
		return ""
	}
	if len(raw) >= 2 && (raw[0] == 0xFF && raw[1] == 0xFE || raw[0] == 0xFE && raw[1] == 0xFF) {
		var order binary.ByteOrder = binary.LittleEndian
		if raw[0] == 0xFE {
			order = binary.BigEndian
		}
		units := make([]uint16, 0, len(raw)/2)
		for b := raw[2:]; len(b) >= 2; b = b[2:] {
			units = append(units, order.Uint16(b))
		}
		raw = []byte(string(utf16.Decode(units)))
	}
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF"))))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var s setupDiag
	if d.Decode(&s) != nil {
		return ""
	}
	oneLine := func(t string) string { return cutText(strings.Join(strings.Fields(t), " "), 400) }
	var out []string
	details := oneLine(s.FailureDetails)
	if details == "" && len(s.FailureData) > 0 {
		details = oneLine(s.FailureData[0])
	}
	name := oneLine(s.ProfileName)
	switch {
	case name == "" && details == "":
		return ""
	case details == "":
		out = append(out, "Windows' own diagnosis (SetupDiag): "+name)
	case name == "":
		out = append(out, "Windows' own diagnosis (SetupDiag): "+details)
	default:
		out = append(out, "Windows' own diagnosis (SetupDiag): "+name+": "+details)
	}
	for _, r := range s.Remediation {
		if r = oneLine(r); r != "" && len(out) < 4 {
			out = append(out, r)
		}
	}
	return strings.Join(out, "\n")
}

// featureUpdatesNotReached is the feature updates among names whose version
// Windows does not run after the restart. A failed upgrade rolls back, and
// Windows may stop offering it, which reads as installed.
func featureUpdatesNotReached(names []string, running string) []string {
	if running == "" {
		return nil
	}
	var out []string
	for _, n := range names {
		if _, v := featureTarget(n); v != "" && len(v) == len(running) && v > running {
			out = append(out, n)
		}
	}
	return out
}

// addUpgradeFailure completes a check after the restart for a job that
// included a feature update: Windows not running the version means it was
// rolled back, whatever is or is not listed, and why goes in the detail.
func addUpgradeFailure(res *proto.AgentActionResult, names []string, running string, since time.Time, diagnosis func(time.Time) string) {
	back := featureUpdatesNotReached(names, running)
	if len(back) == 0 {
		return
	}
	said := fmt.Sprintf("Windows was rolled back and still runs %s: %s", running, strings.Join(back, ", "))
	if res.OK { // nothing listed, or listed with the restart it always asks for
		res.OK, res.RebootRequired, res.Detail = false, false, said
	} else {
		res.Detail += "\n" + said
	}
	if d := diagnosis(since); d != "" {
		res.Detail += "\n" + d
	}
}
