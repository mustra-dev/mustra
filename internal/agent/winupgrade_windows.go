package agent

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsVersionKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	appCompatKey      = windowsVersionKey + `\AppCompatFlags`
)

// registryText reads a value that may be a string or a number.
func registryText(k registry.Key, name string) string {
	if s, _, err := k.GetStringValue(name); err == nil {
		return s
	}
	if n, _, err := k.GetIntegerValue(name); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return ""
}

func registryValue(path, name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	return registryText(k, name)
}

// windowsDisplayVersion is the release that runs, such as 24H2.
func windowsDisplayVersion() string { return registryValue(windowsVersionKey, "DisplayVersion") }

func collectFeatureHolds() []proto.FeatureHold {
	gwx := registryValue(appCompatKey+`\Appraiser\GWX`, "GStatus")
	if gwx == "" {
		return nil
	}
	const list = appCompatKey + `\TargetVersionUpgradeExperienceIndicators`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, list, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(100)
	var readings []holdReading
	for _, n := range names {
		sub, err := registry.OpenKey(registry.LOCAL_MACHINE, list+`\`+n, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		readings = append(readings, holdReading{Key: n, GStatus: registryText(sub, "GStatus"),
			BlockID: registryText(sub, "GatedBlockId"), Reason: registryText(sub, "GatedBlockReason")})
		sub.Close()
	}
	return featureHolds(gwx, readings, windowsDisplayVersion())
}

// setupDiagnosis is what SetupDiag wrote about an upgrade that failed after
// since, or "": an older file is about another attempt.
func setupDiagnosis(since time.Time) string {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return ""
	}
	f, err := os.Open(filepath.Join(dir, "Logs", "SetupDiag", "SetupDiagResults.xml"))
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.ModTime().Before(since) {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSetupDiag+1))
	if err != nil {
		return ""
	}
	return parseSetupDiag(raw)
}
