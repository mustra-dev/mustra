package server

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// Detection read the 5,000 newest open anomalies, so on a large fleet the
// oldest ones were never looked at again and stayed open for good.
func TestAnomaliesPastTheListedOnesStillClose(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	old, tag := idgen.New("anom-"), idgen.New("many-")
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM anomalies WHERE id = '`+old+`' OR id LIKE '`+tag+`%'`) })
	mdmTestExec(t, `INSERT INTO anomalies (id, agent_id, metric, direction, started_at, last_seen_at, baseline_median, baseline_mad, value, peak_value, peak_z, severity, score)
VALUES ('`+old+`', '`+f.ids[0]+`', 'cpu', 'high', now() - interval '9 days', now() - interval '8 days', 1, 1, 9, 9, 9, 'warning', 1)`)
	mdmTestExec(t, `INSERT INTO anomalies (id, agent_id, metric, direction, started_at, last_seen_at, baseline_median, baseline_mad, value, peak_value, peak_z, severity, score)
SELECT '`+tag+`' || n, '`+f.ids[0]+`', '`+tag+`' || n, 'high', now(), now(), 1, 1, 9, 9, 9, 'warning', 1 FROM generate_series(1, `+itoa(store.AnomaliesListed)+`) n`)
	if err := s.detectAnomalies(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if a, err := f.st.GetAnomaly(ctx, old); err != nil || a == nil || a.EndedAt == nil {
		t.Errorf("an anomaly without any values for eight days is still open: %+v %v", a, err)
	}
}
