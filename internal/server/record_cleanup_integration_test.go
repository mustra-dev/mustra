package server

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func cleanupCount(t *testing.T, q string, args ...any) int {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var n int
	if err := conn.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// Notifications are kept three months, and a patch's first sighting while it
// is still being reported.
func TestOldNotificationsAndPatchSightingsAreRemoved(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	mark := idgen.New("old-")
	cleanupCount(t, `WITH n AS (INSERT INTO notifications (id, title, created_at)
		VALUES ($1 || '-old', $1, now() - interval '91 days'), ($1 || '-new', $1, now() - interval '89 days') RETURNING 1) SELECT count(*) FROM n`, mark)
	cleanupCount(t, `WITH n AS (INSERT INTO patch_observations (os, name, new_version, first_seen, last_seen)
		VALUES ($1, 'gone', '1', now() - interval '500 days', now() - interval '401 days'),
		       ($1, 'pending', '1', now() - interval '500 days', now()) RETURNING 1) SELECT count(*) FROM n`, mark)
	s.pruneRecords(context.Background(), time.Now())
	if n := cleanupCount(t, `SELECT count(*) FROM notifications WHERE title = $1`, mark); n != 1 {
		t.Errorf("%d notifications are left, want the recent one", n)
	}
	if n := cleanupCount(t, `SELECT count(*) FROM patch_observations WHERE os = $1`, mark); n != 1 {
		t.Errorf("%d patch sightings are left, want the pending one", n)
	}
}

// Removing an endpoint removes what Reveal found on it from the overview.
func TestDeletedEndpointsLeaveReveal(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	rule, agent := idgen.New("rvl-"), idgen.New("agt-")
	if err := f.st.UpsertRevealRule(ctx, store.RevealRule{ID: rule, Name: "cleanup", Kind: "rule", Enabled: true,
		PatternIDs: []string{"aws_access_key"}, IntervalHours: 24, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteRevealRule(context.Background(), rule) })
	if err := f.st.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "reveal-gone", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := f.st.RecordRevealReport(ctx, proto.RevealReport{AgentID: agent, RuleID: rule, ScanID: "s1", Started: now, Finished: now,
		FilesMatched: 1, Matches: []proto.RevealMatch{{Path: "/home/a/keys", PatternID: "aws_access_key", Count: 1, Confirmed: 1}}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	before, err := f.st.RevealSummary(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.DeleteAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	after, err := f.st.RevealSummary(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if before.ConfirmedFiles-after.ConfirmedFiles != 1 || before.EndpointsWithConfirmed-after.EndpointsWithConfirmed != 1 {
		t.Errorf("before %+v, after %+v", before, after)
	}
}
