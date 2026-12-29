package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// Recording a firing must move the schedule on. When it failed, the
// schedule kept its past next_run_at and the scheduler fired it again every
// minute: a daily fleet-wide patch schedule patched every endpoint each
// minute for over a day.
func TestMarkScheduleRunAdvancesSchedule(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to disposable Postgres")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ranAt := time.Now().UTC().Truncate(time.Second)
	next := ranAt.Add(24 * time.Hour)
	due := ranAt.Add(-time.Hour)

	t.Run("patch schedule", func(t *testing.T) {
		sched, err := s.CreatePatchSchedule(ctx, PatchSchedule{ID: idgen.New("psched-"), Name: "Daily", Kind: "daily", TimeOfDay: "11:00", Enabled: true, NextRunAt: &due})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.MarkPatchScheduleRun(ctx, sched.ID, &due, ranAt, &next); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetPatchSchedule(ctx, sched.ID)
		if err != nil || got == nil {
			t.Fatalf("read back: %v %v", got, err)
		}
		if !got.Enabled || got.NextRunAt == nil || !got.NextRunAt.Equal(next) || got.LastRunAt == nil || !got.LastRunAt.Equal(ranAt) {
			t.Fatalf("not advanced: %+v", got)
		}
		stillDue, err := s.DuePatchSchedules(ctx, ranAt)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range stillDue {
			if d.ID == sched.ID {
				t.Fatal("schedule still due right after it ran")
			}
		}

		// With no next run (a one-off), it is disabled.
		if err := s.MarkPatchScheduleRun(ctx, sched.ID, &next, ranAt, nil); err != nil {
			t.Fatal(err)
		}
		if got, _ = s.GetPatchSchedule(ctx, sched.ID); got.Enabled || got.NextRunAt != nil {
			t.Fatalf("one-off left armed: %+v", got)
		}
	})

	// Sending a run can take minutes. An edit made meanwhile gave the
	// schedule its next time, and the firing must not write over it.
	t.Run("patch schedule edited while it fires", func(t *testing.T) {
		for _, kind := range []string{"daily", "once"} {
			sched, err := s.CreatePatchSchedule(ctx, PatchSchedule{ID: idgen.New("psched-"), Name: "Edited", Kind: kind, TimeOfDay: "11:00", RunAt: &due, Enabled: true, NextRunAt: &due})
			if err != nil {
				t.Fatal(err)
			}
			moved := ranAt.Add(5 * time.Hour)
			edit := *sched
			edit.Kind, edit.TimeOfDay, edit.NextRunAt = "daily", "16:00", &moved
			if _, err := s.UpdatePatchSchedule(ctx, edit); err != nil {
				t.Fatal(err)
			}
			after := &next
			if kind == "once" {
				after = nil
			}
			if err := s.MarkPatchScheduleRun(ctx, sched.ID, &due, ranAt, after); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetPatchSchedule(ctx, sched.ID); !got.Enabled || got.NextRunAt == nil || !got.NextRunAt.Equal(moved) || got.LastRunAt == nil {
				t.Fatalf("%s: the firing undid the edit: %+v", kind, got)
			}
		}
	})

	t.Run("scheduled action", func(t *testing.T) {
		pkg := idgen.New("sw-mark-test-")
		if _, err := s.UpsertSoftwarePackage(ctx, SoftwarePackage{ID: pkg, Name: "Mark test", Commands: map[string]SoftwareOps{}}); err != nil {
			t.Fatal(err)
		}
		sa, err := s.UpsertScheduledAction(ctx, ScheduledAction{ID: idgen.New("sch-"), Name: "Nightly", PackageID: pkg, Operation: "install", Kind: "daily", TimeOfDay: "03:00", Enabled: true, NextRunAt: &due})
		if err != nil {
			t.Fatal(err)
		}
		if booked, err := s.MarkScheduledActionRun(ctx, sa.ID, &due, ranAt, &next); err != nil || !booked {
			t.Fatal(booked, err)
		}
		// Read before that, it would fire a second time.
		if booked, err := s.MarkScheduledActionRun(ctx, sa.ID, &due, ranAt, &next); err != nil || booked {
			t.Fatal("booked twice", err)
		}
		if booked, err := s.MarkScheduledActionRun(ctx, sa.ID, &next, ranAt, nil); err != nil || !booked {
			t.Fatal(booked, err)
		}
		if got, _ := s.GetScheduledAction(ctx, sa.ID); got.Enabled || got.NextRunAt != nil {
			t.Fatalf("one-off left armed: %+v", got)
		}
	})
}
