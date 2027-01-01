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
	restartEndpoint(r)
	r.st.Job.ExpiresAt = time.Now().Add(-time.Second)
	if e := r.run(context.Background()); e != nil {
		t.Fatalf("validation after a late restart: %v", e)
	}
}

// restartEndpoint makes the job's record look like one of an earlier boot.
func restartEndpoint(r *deployRunner) {
	r.st.RebootAt -= 3600
	r.st.RebootFrom = bootMark{BootID: "another boot", Process: "another process", Uptime: 1 << 40}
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
	// Hours off, as with a dead battery: still the same boot, which the system
	// says itself, and where it does not, the agent is still the same process.
	oldID := hostBootID
	t.Cleanup(func() { hostBootID = oldID })
	for _, id := range []string{"boot-1", ""} {
		hostBootID = func() string { return id }
		r.st.RebootFrom.BootID = id
		if id != "" {
			r.st.RebootFrom.Process = "the agent before"
		} else {
			r.st.RebootFrom.Process = thisProcess
		}
		boot += 7200
		if e := r.run(context.Background()); !errors.As(e, &wait) || wait.status != "reboot_required" {
			t.Fatalf("clock set two hours on, boot ID %q: %v", id, e)
		}
	}
	r.st.RebootFrom = bootMark{} // as an agent before 1.45.0 left it
	boot += 90
	if e := r.run(context.Background()); e != nil {
		t.Fatalf("after the restart: %v", e)
	}
}

// On an endpoint whose clock was hours ahead every deployment had expired the
// moment it arrived.
func TestDeployExpiryOnAWrongClock(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name            string
		sent, expires   time.Time
		stays, unexpiry bool
	}{
		{"clock right", now.Add(-time.Second), now.Add(time.Hour), true, true},
		{"five hours ahead", now.Add(-5 * time.Hour), now.Add(-4 * time.Hour), false, true},
		{"two hours behind", now.Add(2 * time.Hour), now.Add(3 * time.Hour), true, true},
		{"from an older server", time.Time{}, now.Add(-4 * time.Hour), true, false},
		{"never expires", now.Add(-5 * time.Hour), time.Time{}, true, true},
	} {
		r := deployTestRunner(t)
		job := proto.DeployJob{ID: "clock", Packages: []proto.DeployPackagePlan{{PackageID: "app"}}, SentAt: c.sent, ExpiresAt: c.expires}
		if e := r.a.store.acceptDeploy(job); e != nil {
			t.Fatal(e)
		}
		states, e := r.a.store.deployStates()
		if e != nil {
			t.Fatal(e)
		}
		for _, st := range states {
			if st.Job.ID != "clock" {
				continue
			}
			if got := st.Job.ExpiresAt; got.Equal(c.expires) != c.stays || (&deployRunner{st: &st}).expired() == c.unexpiry {
				t.Errorf("%s: expires %v, was %v", c.name, got, c.expires)
			}
			if d := st.Job.ExpiresAt.Sub(now.Add(time.Hour)).Abs(); c.name == "five hours ahead" && d > time.Minute {
				t.Errorf("%s: an hour's job expires %v off", c.name, d)
			}
		}
	}
}
