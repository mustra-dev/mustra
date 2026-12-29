package mdm

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// macOS software updates through MDM commands.
//
// Apple deprecated these commands in macOS 26 and removed them in macOS 27
// (mdm/commands/system.update.*.yaml), where only the declarative
// configuration com.apple.configuration.softwareupdate.enforcement.specific
// is left (declarative.go). At the other end, all but the list need a
// supervised Mac, which a user-approved enrollment makes a Mac from
// macOS 11 on.
const (
	updatesFirstMajor   = 11
	updatesRemovedMajor = 27
	// deferralsMajor is the first macOS taking MaxUserDeferrals.
	deferralsMajor = 12
	maxDeferrals   = 30
)

// Install actions (ScheduleOSUpdate's InstallAction). "Default" is left
// out: it does whatever the Mac's state suggests, and whoever sends an
// update should have decided whether it may restart the Mac.
const (
	ActionDownloadOnly        = "DownloadOnly"
	ActionNotifyOnly          = "NotifyOnly"
	ActionInstallLater        = "InstallLater"
	ActionInstallASAP         = "InstallASAP"
	ActionInstallForceRestart = "InstallForceRestart"
)

var installActions = []string{ActionDownloadOnly, ActionNotifyOnly, ActionInstallLater, ActionInstallASAP, ActionInstallForceRestart}

// macOSMajor is the first number of a version, or 0.
func macOSMajor(v string) int {
	first, _, _ := strings.Cut(strings.TrimSpace(v), ".")
	n, err := strconv.ParseUint(first, 10, 8)
	if err != nil {
		return 0
	}
	return int(n)
}

// UpdatesSupported says why the update commands do not work on a macOS
// version, or nil when they do.
func UpdatesSupported(osVersion string) error {
	switch major := macOSMajor(osVersion); {
	case major == 0:
		return errors.New("this Mac has not reported its macOS version; send it Device information first")
	case major < updatesFirstMajor:
		return fmt.Errorf("this Mac runs macOS %s; updating through MDM needs macOS 11 or later", osVersion)
	case major >= updatesRemovedMajor:
		return fmt.Errorf("this Mac runs macOS %s, and Apple removed the MDM update commands in macOS 27; set a deadline for the update instead", osVersion)
	}
	return nil
}

func (p CommandParams) validateUpdate() error {
	if p.ProductKey == "" || len(p.ProductKey) > maxUpdateText || !utf8.ValidString(p.ProductKey) || strings.ContainsFunc(p.ProductKey, unicode.IsControl) {
		return errors.New("ScheduleOSUpdate needs the product_key of an update the Mac listed")
	}
	if !slices.Contains(installActions, p.InstallAction) {
		return errors.New("ScheduleOSUpdate needs an install_action: " + strings.Join(installActions, ", "))
	}
	if p.MaxUserDeferrals < 0 || p.MaxUserDeferrals > maxDeferrals {
		return fmt.Errorf("max_user_deferrals must be between 0 and %d", maxDeferrals)
	}
	if p.MaxUserDeferrals > 0 && p.InstallAction != ActionInstallLater {
		return errors.New("max_user_deferrals goes with install_action InstallLater only")
	}
	return nil
}

// CheckUpdate checks an update request against the update as the Mac listed
// it and the macOS it runs.
func (p CommandParams) CheckUpdate(u AvailableUpdate, osVersion string) error {
	if p.MaxUserDeferrals == 0 {
		return nil
	}
	if macOSMajor(osVersion) < deferralsMajor {
		return errors.New("limiting postponements needs macOS 12 or later")
	}
	if u.Major {
		return errors.New("macOS does not limit postponements of a major upgrade")
	}
	return nil
}

// AvailableUpdate is one update a Mac listed.
type AvailableUpdate struct {
	ProductKey string `json:"product_key"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Build      string `json:"build,omitempty"`
	// DownloadBytes is 0 when the Mac did not say.
	DownloadBytes   int64 `json:"download_bytes,omitempty"`
	RestartRequired bool  `json:"restart_required"`
	Critical        bool  `json:"critical"`
	// Major is an upgrade to another macOS version, such as 15 to 26.
	Major bool `json:"major"`
	// MacOS marks an update of macOS itself, not of Safari or its data files.
	MacOS bool `json:"macos"`
	// NeedsBootstrapToken: the Mac asks for a user's password unless it can
	// fetch its bootstrap token.
	NeedsBootstrapToken bool `json:"needs_bootstrap_token"`
}

const (
	// A Mac lists a handful. The answers are the device's own words, so
	// what is taken from them is bounded.
	maxUpdates    = 100
	maxUpdateText = 255
)

type anyMap map[string]any

func (m anyMap) str(k string) string {
	s, _ := m[k].(string)
	if len(s) > maxUpdateText {
		s = strings.ToValidUTF8(s[:maxUpdateText], "")
	}
	return s
}
func (m anyMap) yes(k string) bool { b, _ := m[k].(bool); return b }
func (m anyMap) num(k string) float64 {
	n, _ := m[k].(float64)
	return n
}

// updateRows reads a stored answer, skipping what is not a dictionary
// naming a product.
func updateRows(raw json.RawMessage) []anyMap {
	var list []any
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	var out []anyMap
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok || anyMap(m).str("ProductKey") == "" {
			continue
		}
		if out = append(out, m); len(out) == maxUpdates {
			break
		}
	}
	return out
}

// ParseAvailableUpdates reads a stored AvailableOSUpdates answer.
func ParseAvailableUpdates(raw json.RawMessage) []AvailableUpdate {
	out := []AvailableUpdate{}
	for _, m := range updateRows(raw) {
		key, _ := m["ProductKey"].(string)
		u := AvailableUpdate{ProductKey: key, Name: m.str("HumanReadableName"), Version: m.str("Version"), Build: m.str("Build"),
			RestartRequired: m.yes("RestartRequired"), Critical: m.yes("IsCritical"), Major: m.yes("IsMajorOSUpdate"),
			NeedsBootstrapToken: m.yes("RequiresBootstrapToken")}
		if u.Name == "" {
			u.Name = m.str("ProductKey")
		}
		if n := m.num("DownloadSize"); n > 0 && n < 1<<50 {
			u.DownloadBytes = int64(n)
		}
		u.MacOS = u.Major || strings.HasPrefix(u.Name, "macOS") || strings.HasPrefix(key, "MSU_UPDATE")
		out = append(out, u)
	}
	return out
}

// States of an update somebody asked for, as far as the Mac has told.
const (
	UpdateWaiting     = "waiting"     // not fetched or not answered yet
	UpdateCancelled   = "cancelled"   // cancelled or expired before the Mac took it
	UpdateFailed      = "failed"      // the Mac refused it, or could not download or install it
	UpdateAccepted    = "accepted"    // scheduled; nothing reported since
	UpdateDownloading = "downloading" //
	UpdateDownloaded  = "downloaded"  // waiting for its time or for the person
	UpdateInstalling  = "installing"  //
	UpdateInstalled   = "installed"   // the Mac reports the version
	UpdateGone        = "gone"        // no longer offered: installed, or replaced by a newer one
)

// UpdateSettled reports whether asking the Mac again would tell nothing new.
func UpdateSettled(state string) bool {
	switch state {
	case UpdateCancelled, UpdateFailed, UpdateInstalled, UpdateGone:
		return true
	}
	return false
}

// UpdateAttempt is one ScheduleOSUpdate command, as stored.
type UpdateAttempt struct {
	Params     json.RawMessage
	State      string
	SentAt     *time.Time
	Result     json.RawMessage
	ErrorChain json.RawMessage
}

// UpdateReports is what the Mac last answered about updates, and when.
type UpdateReports struct {
	OSVersion    string
	DeviceInfoAt *time.Time
	Available    json.RawMessage
	AvailableAt  *time.Time
	Status       json.RawMessage
	StatusAt     *time.Time
}

// UpdateProgress is how an update somebody asked for stands.
type UpdateProgress struct {
	State string `json:"state"`
	// Detail is the Mac's reason for a failure.
	Detail string `json:"detail,omitempty"`
	// Percent is how much is downloaded, while it is downloading.
	Percent int `json:"percent"`
	// DeferralsLeft and NextInstall are what the Mac says about an update
	// the person is putting off (macOS 12.3 and later).
	DeferralsLeft *int   `json:"deferrals_left,omitempty"`
	NextInstall   string `json:"next_install,omitempty"`
}

// ProgressOf works out how an update stands. An acknowledged command only
// means the Mac scheduled it, so "installed" is said only when the Mac has
// since reported the version, and each report counts only if it is newer
// than the command.
func ProgressOf(a UpdateAttempt, r UpdateReports) UpdateProgress {
	var p CommandParams
	_ = json.Unmarshal(a.Params, &p)
	after := func(at *time.Time) bool { return a.SentAt != nil && at != nil && at.After(*a.SentAt) }
	// First, because a Mac that restarts into the update may never have
	// answered the command.
	if p.UpdateIsOS && after(r.DeviceInfoAt) && sameVersion(p.UpdateVersion, r.OSVersion) {
		return UpdateProgress{State: UpdateInstalled, Percent: 100}
	}
	switch a.State {
	case StateQueued, StateSent, StateNotNow:
		return UpdateProgress{State: UpdateWaiting}
	case StateCancelled, StateExpired:
		return UpdateProgress{State: UpdateCancelled}
	case StateError, StateFormatError:
		return UpdateProgress{State: UpdateFailed, Detail: chainText(a.ErrorChain)}
	}
	for _, m := range updateRows(a.Result) {
		if k, _ := m["ProductKey"].(string); k != p.ProductKey {
			continue
		}
		st := m.str("Status")
		if m.str("InstallAction") == "Error" || strings.Contains(st, "Failed") || strings.Contains(st, "Insufficient") || strings.Contains(st, "Requires") {
			chain, _ := json.Marshal(m["ErrorChain"])
			detail := chainText(chain)
			if detail == "" {
				detail = st
			}
			return UpdateProgress{State: UpdateFailed, Detail: detail}
		}
	}
	if after(r.StatusAt) {
		for _, m := range updateRows(r.Status) {
			if k, _ := m["ProductKey"].(string); k != p.ProductKey {
				continue
			}
			out := UpdateProgress{State: UpdateAccepted, NextInstall: m.str("NextScheduledInstall")}
			if f := m.num("DownloadPercentComplete"); f > 0 && f <= 1 {
				out.Percent = int(f * 100)
			}
			if n, ok := m["DeferralsRemaining"].(float64); ok && n >= 0 && n <= 1000 {
				v := int(n)
				out.DeferralsLeft = &v
			}
			switch {
			case m.str("Status") == "Installing":
				out.State, out.Percent = UpdateInstalling, 100
			case m.yes("IsDownloaded"):
				out.State, out.Percent = UpdateDownloaded, 100
			case m.str("Status") == "Downloading":
				out.State = UpdateDownloading
			}
			return out
		}
	}
	if after(r.AvailableAt) && !slices.ContainsFunc(updateRows(r.Available), func(m anyMap) bool { k, _ := m["ProductKey"].(string); return k == p.ProductKey }) {
		return UpdateProgress{State: UpdateGone}
	}
	return UpdateProgress{State: UpdateAccepted}
}

// sameVersion compares versions as macOS writes them: 26.0 is also 26.
func sameVersion(a, b string) bool {
	trim := func(v string) string { return strings.TrimSuffix(strings.TrimSpace(v), ".0") }
	return a != "" && trim(a) == trim(b)
}

// ErrorChainText is the Mac's reason in a command's stored error chain.
func ErrorChainText(raw json.RawMessage) string { return chainText(raw) }

// chainText is an error chain's first description, from a command's stored
// chain or from inside an UpdateResults entry.
func chainText(raw json.RawMessage) string {
	var list []any
	if json.Unmarshal(raw, &list) != nil {
		return ""
	}
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		for _, k := range []string{"us_english", "description", "USEnglishDescription", "LocalizedDescription"} {
			if s := anyMap(m).str(k); s != "" {
				return s
			}
		}
	}
	return ""
}
