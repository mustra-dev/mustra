package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// A written briefing stands in for the one mustra had for its CVE, and the
// other way round once it is archived or deleted. The endpoints have been
// vulnerable just as long: starting afresh put automatic patching off by the
// whole wait again and repeated every notification.
func TestExposuresFollowTheirCVEBetweenBriefings(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := testAgent(t, s)
	cve := fmt.Sprintf("CVE-2099-%d", 100000+time.Now().UnixNano()%800000)
	kev := "kev-" + cve
	if _, err := s.pool.Exec(ctx, `INSERT INTO kev_entries (cve, due_date) VALUES ($1, current_date - 30)`, cve); err != nil {
		t.Fatal(err)
	}
	brief := ThreatBrief{ID: idgen.New("tb-"), Title: "ours", CVEs: []string{cve}}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = s.SyncThreatExposures(bg, map[string][]string{})
		_ = s.DeleteThreatBrief(bg, brief.ID)
		_ = s.MarkThreatAlerted(bg, kev, 0, true)
		_, _ = s.pool.Exec(bg, `DELETE FROM kev_entries WHERE cve = $1`, cve)
	})
	sync := func(key string) ThreatExposure {
		t.Helper()
		got, err := s.SyncThreatExposures(ctx, map[string][]string{key: {agent}})
		if err != nil {
			t.Fatal(err)
		}
		return got[key][agent]
	}
	sync(kev)
	week := time.Now().AddDate(0, 0, -7).UTC().Truncate(time.Second)
	if _, err := s.pool.Exec(ctx, `UPDATE threat_exposures SET first_seen = $2, overdue_notified = true, attempts = 3, gave_up = true WHERE brief_key = $1`, kev, week); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkThreatAlerted(ctx, kev, 1, false); err != nil {
		t.Fatal(err)
	}
	check := func(when, key string) {
		t.Helper()
		e := sync(key)
		if !e.FirstSeen.Equal(week) || !e.OverdueNotified {
			t.Errorf("%s: first seen %s, overdue notified %v", when, e.FirstSeen, e.OverdueNotified)
		}
		// Its packages may be others, so it gets its own attempts.
		if e.Attempts != 0 || e.GaveUp {
			t.Errorf("%s: %d attempts, gave up %v", when, e.Attempts, e.GaveUp)
		}
		if alerted, err := s.ThreatAlerted(ctx); err != nil || !alerted[key] {
			t.Errorf("%s: it would notify again (%v)", when, err)
		}
	}
	save := func() {
		t.Helper()
		if _, err := s.SaveThreatBrief(ctx, brief); err != nil {
			t.Fatal(err)
		}
	}
	save()
	check("written", brief.ID)
	_ = s.MarkThreatAlerted(ctx, kev, 0, true)
	brief.Archived = true
	save()
	check("archived", kev)
	_ = s.MarkThreatAlerted(ctx, brief.ID, 0, true)
	brief.Archived = false
	save()
	check("brought back", brief.ID)
	_ = s.MarkThreatAlerted(ctx, kev, 0, true)
	if err := s.DeleteThreatBrief(ctx, brief.ID); err != nil {
		t.Fatal(err)
	}
	check("deleted", kev)

	// A CVE that is not in CISA's list has no such briefing. A mark left
	// for it would keep the first notification back if it is listed later.
	other := ThreatBrief{ID: idgen.New("tb-"), Title: "unlisted", CVEs: []string{"CVE-2099-1"}}
	if _, err := s.SaveThreatBrief(ctx, other); err != nil {
		t.Fatal(err)
	}
	_ = s.MarkThreatAlerted(ctx, other.ID, 1, false)
	if err := s.DeleteThreatBrief(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if alerted, _ := s.ThreatAlerted(ctx); alerted["kev-CVE-2099-1"] {
		t.Error("an unlisted CVE was marked as notified")
	}
}
