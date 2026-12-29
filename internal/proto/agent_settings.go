package proto

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The software component scan's part of AgentSettings. The server checks a
// profile with these rules before it is saved and the agent checks it again
// before it is applied, so both hold the same bounds.

const (
	// SettingOn and SettingOff are the values of a switch in AgentSettings;
	// empty leaves the endpoint alone.
	SettingOn  = "on"
	SettingOff = "off"
	// SBOMPathsDefault, as the only entry of SBOMRoots or SBOMExclude, goes
	// back to the platform's own list after an earlier profile changed it.
	SBOMPathsDefault = "default"
	// SBOMIntervalOff turns scheduled scans off.
	SBOMIntervalOff = -1

	MinSBOMIntervalSeconds = int(time.Hour / time.Second)
	MaxSBOMIntervalSeconds = int(30 * 24 * time.Hour / time.Second)
	MaxSBOMRoots           = 32
	MaxSBOMExcludes        = 64
	maxSBOMPathLen         = 512
)

// The names HostSet uses.
const (
	HostSetContainerChecks = "container_update_checks"
	HostSetSBOMRoots       = "sbom_roots"
	HostSetSBOMInterval    = "sbom_interval_seconds"
)

// CheckScanSettings validates the container and component scan settings.
func (s AgentSettings) CheckScanSettings() error {
	switch s.ContainerUpdateChecks {
	case "", SettingOn, SettingOff:
	default:
		return errors.New("container_update_checks must be on, off or empty")
	}
	if n := s.SBOMIntervalSeconds; n != 0 && n != SBOMIntervalOff && (n < MinSBOMIntervalSeconds || n > MaxSBOMIntervalSeconds) {
		return fmt.Errorf("sbom_interval_seconds must be %d to %d, %d for no scheduled scans, or 0 to leave it alone",
			MinSBOMIntervalSeconds, MaxSBOMIntervalSeconds, SBOMIntervalOff)
	}
	if err := checkSBOMPaths("sbom_roots", s.SBOMRoots, MaxSBOMRoots, false); err != nil {
		return err
	}
	return checkSBOMPaths("sbom_exclude", s.SBOMExclude, MaxSBOMExcludes, true)
}

func checkSBOMPaths(field string, paths []string, most int, patterns bool) error {
	if len(paths) == 1 && paths[0] == SBOMPathsDefault {
		return nil
	}
	if len(paths) > most {
		return fmt.Errorf("%s: at most %d paths", field, most)
	}
	for _, p := range paths {
		switch {
		case p == SBOMPathsDefault:
			return fmt.Errorf("%s: %q stands alone", field, SBOMPathsDefault)
		case len(p) > maxSBOMPathLen || !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl):
			return fmt.Errorf("%s: a path is over %d bytes or contains a control character", field, maxSBOMPathLen)
		case !strings.HasPrefix(p, "/") && !IsWindowsPath(p):
			// Includes \\server\share: the scan reads local disks only.
			return fmt.Errorf(`%s: %q is not a full local path (/opt/apps or C:\Apps)`, field, p)
		case slices.Contains(strings.FieldsFunc(p, isPathSeparator), ".."):
			return fmt.Errorf("%s: %q contains ..", field, p)
		case !patterns && strings.ContainsAny(p, "*?"):
			return fmt.Errorf("%s: %q is a pattern; name the folder", field, p)
		}
		if patterns {
			if _, err := path.Match(strings.ReplaceAll(p, `\`, "/"), ""); err != nil {
				return fmt.Errorf("%s: %q is not a valid pattern", field, p)
			}
		}
	}
	return nil
}

func isPathSeparator(r rune) bool { return r == '/' || r == '\\' }

// IsWindowsPath reports a path that starts at a drive's root (C:\Apps).
func IsWindowsPath(p string) bool {
	return len(p) >= 3 && p[1] == ':' && isPathSeparator(rune(p[2])) &&
		(p[0] >= 'a' && p[0] <= 'z' || p[0] >= 'A' && p[0] <= 'Z')
}
