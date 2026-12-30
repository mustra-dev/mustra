package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// expiringJob installs in two steps, the first of which outlasts the job.
func expiringJob(t *testing.T, afterReboot bool) (*deployRunner, string) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix shell")
	}
	r := deployTestRunner(t)
	marker := filepath.Join(t.TempDir(), "installed")
	there := &proto.DeployCheck{Kind: "file_exists", Path: marker}
	a := proto.DeployAction{Validation: there, ValidateAfterReboot: afterReboot, Steps: []proto.DeployStep{
		{ID: "slow", Script: &proto.DeployScript{Language: "shell", Source: "sleep 1"}},
		{ID: "installer", Script: &proto.DeployScript{Language: "shell", Source: `printf x >> "$MUSTRA_PARAM_path"`}}}}
	r.st.Job.Packages = []proto.DeployPackagePlan{{PackageID: "app", Operation: "install", Parameters: map[string]string{"path": marker},
		Variant: proto.DeployVariant{OS: runtime.GOOS, Detection: there, Actions: map[string]proto.DeployAction{"install": a}}}}
	r.st.Job.ExpiresAt = time.Now().Add(700 * time.Millisecond)
	return r, marker
}

// A job that expired while its installer ran was called expired, with the
// software on the endpoint and nobody having checked it, or stopped between
// two steps with it half there.
func TestDeployExpiryDoesNotStopBegunWork(t *testing.T) {
	r, marker := expiringJob(t, false)
	if e := r.run(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(marker); e != nil {
		t.Fatal(e)
	}
}

func TestDeployExpiryBoundsWaiting(t *testing.T) {
	var stop deployStop
	r, marker := expiringJob(t, false)
	r.st.Job.ExpiresAt = time.Now().Add(-time.Second)
	if e := r.run(context.Background()); !errors.As(e, &stop) || stop.status != "expired" {
		t.Fatalf("a job nobody started in time: %v", e)
	}
	if _, e := os.Stat(marker); e == nil {
		t.Fatal("an expired job was started")
	}

	// Begun, and then waiting for a restart that does not come in time.
	r, _ = expiringJob(t, true)
	if e := r.run(context.Background()); !errors.As(e, &stop) || stop.status != "expired" {
		t.Fatalf("waiting for a restart past its expiry: %v", e)
	}
	// One that did restart is judged by what it finds.
	r, _ = expiringJob(t, true)
	r.st.Job.ExpiresAt = time.Now().Add(3 * time.Second)
	var wait deployWait
	if e := r.run(context.Background()); !errors.As(e, &wait) {
		t.Fatalf("expected the reboot checkpoint: %v", e)
	}
	r.st.RebootAt -= 600
	r.st.Job.ExpiresAt = time.Now().Add(-time.Second)
	if e := r.run(context.Background()); e != nil {
		t.Fatalf("validation after a late restart: %v", e)
	}
}

// Windows, and Linux in a container, work the boot time out from the clock and
// the uptime, so the same boot is a second or two off once the clock is
// corrected. That was taken for the restart, and validation ran before it.
func TestDeployRebootIsNotAClockCorrection(t *testing.T) {
	r, _ := expiringJob(t, true)
	r.st.Job.ExpiresAt = time.Time{}
	old := hostBootTime
	t.Cleanup(func() { hostBootTime = old })
	boot := uint64(1_800_000_000)
	hostBootTime = func(context.Context) (uint64, error) { return boot, nil }
	var wait deployWait
	for _, at := range []uint64{boot, boot + 1, boot - 2} {
		boot = at
		if e := r.run(context.Background()); !errors.As(e, &wait) || wait.status != "reboot_required" {
			t.Fatalf("boot time %d: %v", at, e)
		}
	}
	boot += 90
	if e := r.run(context.Background()); e != nil {
		t.Fatalf("after the restart: %v", e)
	}
}
