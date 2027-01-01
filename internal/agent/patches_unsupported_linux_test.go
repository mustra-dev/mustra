package agent

import (
	"errors"
	"testing"
)

// A distribution without a package manager mustra knows is the same at every
// collection, and was logged as an error each time.
func TestPatchesWithoutAPackageManager(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if aptPresent() || zypperPresent() || apkPresent() || pacmanPresent() || inHAOSAddon() {
		t.Skip("a package manager is found without PATH")
	}
	if _, err := collectPatchesLinux(t.Context(), nil, "agt-0123456789abcdef"); !errors.Is(err, errSensorUnsupported) {
		t.Errorf("got %v, want it to be unsupported", err)
	}
}
