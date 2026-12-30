package agent

import (
	"strings"
	"testing"
)

// 0x81 is ü in the code pages of both American (437) and most of European
// Windows (850).
func TestOEMTextOnWindows(t *testing.T) {
	out, err := runSoftwareCommandIn(t.Context(), `cmd /c "chcp"`, 60, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := oemText([]byte("f\x81r\r\n")); got != "für\r\n" {
		t.Errorf("%q (console says %q)", got, strings.TrimSpace(out))
	}
	out, err = runSoftwareCommandIn(t.Context(), `Write-Output 'Gerät €'`, 60, "")
	if err != nil || strings.TrimSpace(out) != "Gerät €" {
		t.Errorf("PowerShell: %q, %v", out, err)
	}
}
