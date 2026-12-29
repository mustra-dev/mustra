package mdm

import (
	"errors"
	"fmt"
)

// UpdateSettings are a Mac's software update settings
// (declarative/declarations/configurations/softwareupdate.settings.yaml):
// deferrals, automatic updates and notifications. What is left out stays
// with the Mac and the person using it.
type UpdateSettings struct {
	// MajorDeferralDays hides a new major version (27.0) for that many days
	// after its release, 1 to 90.
	MajorDeferralDays int `json:"major_deferral_days,omitempty"`
	// MinorDeferralDays does the same for minor versions (27.1), and
	// SystemDeferralDays for updates that are not macOS itself.
	MinorDeferralDays  int `json:"minor_deferral_days,omitempty"`
	SystemDeferralDays int `json:"system_deferral_days,omitempty"`
	// Download says who decides whether updates download by themselves:
	// Allowed (the person), AlwaysOn or AlwaysOff.
	Download string `json:"download,omitempty"`
	// InstallOS is the same for installing macOS updates, and
	// InstallSecurity for security updates. Neither works without automatic
	// downloads.
	InstallOS       string `json:"install_os,omitempty"`
	InstallSecurity string `json:"install_security,omitempty"`
	// Notifications false leaves only the last hour's reminders of a
	// deadline and the restart countdown; true shows them all.
	Notifications *bool `json:"notifications,omitempty"`
}

// Validate checks what an operator chose.
func (s UpdateSettings) Validate() error {
	if s == (UpdateSettings{}) {
		return errors.New("choose at least one setting")
	}
	for _, d := range []struct {
		name string
		days int
	}{{"major_deferral_days", s.MajorDeferralDays}, {"minor_deferral_days", s.MinorDeferralDays}, {"system_deferral_days", s.SystemDeferralDays}} {
		if d.days < 0 || d.days > 90 {
			return fmt.Errorf("%s must be between 1 and 90, or left out", d.name)
		}
	}
	for _, a := range []struct{ name, value string }{{"download", s.Download}, {"install_os", s.InstallOS}, {"install_security", s.InstallSecurity}} {
		switch a.value {
		case "", "Allowed", "AlwaysOn", "AlwaysOff":
		default:
			return fmt.Errorf("%s must be Allowed, AlwaysOn or AlwaysOff", a.name)
		}
	}
	if s.Download == "AlwaysOff" && (s.InstallOS == "AlwaysOn" || s.InstallSecurity == "AlwaysOn") {
		return errors.New("macOS installs updates by itself only when it may download them; download cannot be AlwaysOff")
	}
	return nil
}

func (s UpdateSettings) payload() map[string]any {
	p := map[string]any{}
	deferrals, automatic := map[string]any{}, map[string]any{}
	for k, days := range map[string]int{"MajorPeriodInDays": s.MajorDeferralDays, "MinorPeriodInDays": s.MinorDeferralDays, "SystemPeriodInDays": s.SystemDeferralDays} {
		if days > 0 {
			deferrals[k] = days
		}
	}
	for k, v := range map[string]string{"Download": s.Download, "InstallOSUpdates": s.InstallOS, "InstallSecurityUpdate": s.InstallSecurity} {
		if v != "" {
			automatic[k] = v
		}
	}
	if len(deferrals) > 0 {
		p["Deferrals"] = deferrals
	}
	if len(automatic) > 0 {
		p["AutomaticActions"] = automatic
	}
	if s.Notifications != nil {
		p["Notifications"] = *s.Notifications
	}
	return p
}

// Same reports whether two choices come to the same settings.
func (s UpdateSettings) Same(o UpdateSettings) bool {
	return Declarations(nil, &s).Token() == Declarations(nil, &o).Token()
}

// Acceptance is what the Mac said about these settings, and why.
func (s UpdateSettings) Acceptance(st DeclarativeStatus) (state, reason string) {
	return Declarations(nil, &s).acceptance(st, declSettingsID, declSettingsActivationID)
}

// SettingsSupported says why a Mac takes no update settings, or nil.
func SettingsSupported(osVersion string, supervised *bool, st DeclarativeStatus) error {
	switch major := macOSMajor(osVersion); {
	case major == 0:
		return errors.New("this Mac has not reported its macOS version; send it Device information first")
	case major < settingsFirstMajor:
		return fmt.Errorf("this Mac runs macOS %s; update settings need macOS %d or later", osVersion, settingsFirstMajor)
	case supervised != nil && !*supervised:
		return errors.New("this Mac says it is not supervised, and macOS takes update settings on supervised Macs only")
	case st.CanSet != nil && !*st.CanSet:
		return errors.New("this Mac says it does not support update settings")
	}
	return nil
}
