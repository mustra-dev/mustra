package store

import (
	"context"
	"math/rand/v2"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/saasmon"
)

func saasStore(t *testing.T) (*Store, string) {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	agent := idgen.New("agt-")
	if err := s.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "saas-" + agent, OS: "linux", Arch: "amd64", Version: "1"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(context.Background(), agent) })
	return s, agent
}

func saasTestApp(t *testing.T, s *Store) string {
	t.Helper()
	id := "it-" + idgen.New("")[:12]
	if _, err := s.CreateSaaSApp(context.Background(), SaaSApp{ID: id, Name: "Integration " + id, Domains: []string{id + ".example"}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteSaaSApp(context.Background(), id) })
	return id
}

func saasAgg(app string, at time.Time, navs, bucket int) proto.SaaSAggregate {
	h := make([]int, proto.SaaSHistogramLen)
	h[bucket] = navs
	return proto.SaaSAggregate{App: app, Browser: "chrome", WindowStart: at, WindowSeconds: 300, Navigations: navs,
		TTFBHist: h, DCLHist: h, LoadHist: h, Requests: navs * 10, Req5xx: 1, JSErrors: 2}
}

func TestSaaSBatchesAreIdempotentAndAdditive(t *testing.T) {
	s, agent := saasStore(t)
	ctx := context.Background()
	app := saasTestApp(t, s)
	w := time.Now().UTC().Truncate(5 * time.Minute).Add(-time.Hour)

	if ok, err := s.RecordSaaSBatch(ctx, agent, "batch-one-"+app, "1.0.0", []proto.SaaSAggregate{saasAgg(app, w, 10, 2)}); err != nil || !ok {
		t.Fatalf("first batch: %v %v", ok, err)
	}
	// The same batch again (a redelivery): no change.
	if ok, err := s.RecordSaaSBatch(ctx, agent, "batch-one-"+app, "1.0.0", []proto.SaaSAggregate{saasAgg(app, w, 10, 2)}); err != nil || ok {
		t.Fatalf("redelivery applied: %v %v", ok, err)
	}
	// Another batch for the same window adds, bucket by bucket.
	if _, err := s.RecordSaaSBatch(ctx, agent, "batch-two-"+app, "1.0.1", []proto.SaaSAggregate{saasAgg(app, w, 5, 9)}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.SaaSRollup(ctx, SaaSRollupQuery{Since: w.Add(-time.Hour), Until: w.Add(time.Hour), AppID: app, GroupBy: SaaSByAgent})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Key != agent || rows[0].Endpoints != 1 {
		t.Fatalf("rows %+v", rows)
	}
	tot := rows[0].Totals
	if tot.Navigations != 15 || tot.TTFBHist[2] != 10 || tot.TTFBHist[9] != 5 || tot.Requests != 150 || tot.Req5xx != 2 || tot.JSErrors != 4 {
		t.Fatalf("totals %+v", tot)
	}
	// Grouping by app and by time bucket sees the same numbers.
	byApp, _ := s.SaaSRollup(ctx, SaaSRollupQuery{Since: w.Add(-time.Hour), Until: w.Add(time.Hour), AppID: app, GroupBy: SaaSByApp})
	byBucket, _ := s.SaaSRollup(ctx, SaaSRollupQuery{Since: w.Add(-time.Hour), Until: w.Add(time.Hour), AppID: app, GroupBy: SaaSByBucket, BucketSeconds: 3600})
	if len(byApp) != 1 || byApp[0].Totals.Navigations != 15 || len(byBucket) != 1 || byBucket[0].Totals.Navigations != 15 {
		t.Fatalf("by app %+v, by bucket %+v", byApp, byBucket)
	}
	if want := w.Truncate(time.Hour); !byBucket[0].Bucket.Equal(want) {
		t.Fatalf("bucket %v, want %v", byBucket[0].Bucket, want)
	}
	if r := saasmon.Compute(tot, saasmon.DefaultScoring); r.Score == nil {
		t.Fatal("15 loads should score")
	}
	eps, err := s.ListSaaSEndpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range eps {
		if e.AgentID == agent {
			found = e.ExtensionVersion == "1.0.1"
		}
	}
	if !found {
		t.Fatal("endpoint's extension version not recorded")
	}
}

func TestSaaSRetentionAndDelete(t *testing.T) {
	s, agent := saasStore(t)
	ctx := context.Background()
	app := saasTestApp(t, s)
	old := time.Now().UTC().Truncate(5*time.Minute).AddDate(0, 0, -40)
	recent := time.Now().UTC().Truncate(5 * time.Minute).Add(-10 * time.Minute)
	if _, err := s.RecordSaaSBatch(ctx, agent, "ret-"+app, "", []proto.SaaSAggregate{saasAgg(app, old, 3, 1), saasAgg(app, recent, 4, 1)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PruneSaaS(ctx, time.Now().AddDate(0, 0, -30)); err != nil {
		t.Fatal(err)
	}
	rows, _ := s.SaaSRollup(ctx, SaaSRollupQuery{Since: old.Add(-time.Hour), Until: time.Now().Add(time.Hour), AppID: app, GroupBy: SaaSByApp})
	if len(rows) != 1 || rows[0].Totals.Navigations != 4 {
		t.Fatalf("after retention: %+v", rows)
	}
	// Deleting the app deletes what was measured of it.
	if err := s.DeleteSaaSApp(ctx, app); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM saas_samples WHERE app_id = $1`, app).Scan(&n); err != nil || n != 0 {
		t.Fatalf("samples left after delete: %d %v", n, err)
	}
	if err := s.DeleteSaaSApp(ctx, app); err != ErrSaaSAppNotFound {
		t.Fatalf("second delete: %v", err)
	}
}

// The default apps are seeded once: one the administrator deleted stays
// deleted when the schema is applied again on the next start.
func TestSaaSSeedRespectsDeletion(t *testing.T) {
	s, _ := saasStore(t)
	ctx := context.Background()
	apps, err := s.ListSaaSApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var zoom *SaaSApp
	for i := range apps {
		if apps[i].ID == "zoom" {
			zoom = &apps[i]
		}
	}
	if zoom == nil {
		t.Skip("the seeded zoom app was already removed from this database")
	}
	if !zoom.Builtin {
		t.Fatal("seeded app not marked builtin")
	}
	if err := s.DeleteSaaSApp(ctx, "zoom"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.pool.Exec(context.Background(), `INSERT INTO saas_apps (id, name, domains, builtin) VALUES ('zoom', 'Zoom', ARRAY['zoom.us'], true) ON CONFLICT DO NOTHING`)
	})
	again, err := Open(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, err := again.GetSaaSApp(ctx, "zoom"); err != ErrSaaSAppNotFound {
		t.Fatalf("deleted default app came back: %v", err)
	}
}

// saasSums is every grouping of an app's measurements in a period, for
// comparing what hourly sums give with five-minute rows alone.
func saasSums(t *testing.T, s *Store, app string, since, until time.Time) map[string][]SaaSRollupRow {
	t.Helper()
	out := map[string][]SaaSRollupRow{}
	for name, q := range map[string]SaaSRollupQuery{
		"app": {GroupBy: SaaSByApp}, "agent": {GroupBy: SaaSByAgent}, "site": {GroupBy: SaaSByAppSite},
		"5m": {GroupBy: SaaSByBucket, BucketSeconds: 300}, "1h": {GroupBy: SaaSByBucket, BucketSeconds: 3600},
		"6h": {GroupBy: SaaSByBucket, BucketSeconds: 6 * 3600}, "24h": {GroupBy: SaaSByBucket, BucketSeconds: 24 * 3600},
	} {
		q.Since, q.Until, q.AppID = since, until, app
		rows, err := s.SaaSRollup(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = rows
	}
	return out
}

func setHourlyMark(t *testing.T, s *Store, v string) {
	t.Helper()
	if err := s.SetSetting(context.Background(), settingSaaSHourly, v, "test"); err != nil {
		t.Fatal(err)
	}
}

func backfillSaaS(t *testing.T, s *Store) (steps int) {
	t.Helper()
	for {
		done, err := s.BackfillSaaSHour(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if done {
			return steps
		}
		steps++
	}
}

// Hourly sums give the same numbers as five-minute rows, for periods that
// start and end inside an hour, with reports arriving long after their hour,
// before, during and after the hours from an older version are filled in.
func TestSaaSHourlySumsEqualFiveMinuteRows(t *testing.T) {
	s, agent := saasStore(t)
	ctx := context.Background()
	app := saasTestApp(t, s)
	second := idgen.New("agt-")
	if err := s.UpsertOnRegister(ctx, second, proto.AgentInfo{Hostname: "saas-" + second, OS: "linux", Site: "site-" + app}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(context.Background(), second) })
	backfillSaaS(t, s)
	t.Cleanup(func() { setHourlyMark(t, s, saasHourlyAll) })

	rng := rand.New(rand.NewPCG(1, 2))
	base := time.Now().UTC().Truncate(time.Hour).Add(-50 * time.Hour)
	report := func(at time.Time) {
		t.Helper()
		who := []string{agent, second}[rng.IntN(2)]
		a := saasAgg(app, at, 1+rng.IntN(40), rng.IntN(proto.SaaSHistogramLen))
		a.LoadHist = make([]int, proto.SaaSHistogramLen)
		a.LoadHist[rng.IntN(proto.SaaSHistogramLen)] = a.Navigations
		if rng.IntN(2) == 0 { // half are from an extension that times no changes of view
			a.RouteChanges = 1 + rng.IntN(5)
			a.RouteHist = make([]int, proto.SaaSHistogramLen)
			a.RouteHist[rng.IntN(proto.SaaSHistogramLen)] = a.RouteChanges
		}
		a.Nav4xx, a.Nav5xx, a.NavFailed, a.Req4xx, a.ReqFailed = rng.IntN(3), rng.IntN(3), rng.IntN(3), rng.IntN(3), rng.IntN(3)
		a.Browser = []string{"chrome", "edge"}[rng.IntN(2)]
		if _, err := s.RecordSaaSBatch(ctx, who, idgen.New("b-"), "1", []proto.SaaSAggregate{a}); err != nil {
			t.Fatal(err)
		}
	}
	anywhere := func() time.Time { return base.Add(time.Duration(rng.IntN(48*12)) * 5 * time.Minute) }
	since, until := base.Add(95*time.Minute), base.Add(47*time.Hour+10*time.Minute)
	check := func(when string) {
		t.Helper()
		mark, err := s.GetSetting(ctx, settingSaaSHourly)
		if err != nil {
			t.Fatal(err)
		}
		got := saasSums(t, s, app, since, until)
		inside := saasSums(t, s, app, base.Add(5*time.Minute), base.Add(40*time.Minute))
		setHourlyMark(t, s, "") // five-minute rows alone
		want := saasSums(t, s, app, since, until)
		wantInside := saasSums(t, s, app, base.Add(5*time.Minute), base.Add(40*time.Minute))
		setHourlyMark(t, s, mark)
		if len(want["agent"]) != 2 || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(inside, wantInside) {
			t.Fatalf("%s: hourly sums differ from the five-minute rows\n got %+v\nwant %+v", when, got["app"], want["app"])
		}
	}
	for range 200 {
		report(anywhere())
	}
	check("written with the rows")

	// As an older version left it: rows and no hourly sums.
	setHourlyMark(t, s, "")
	if _, err := s.pool.Exec(ctx, `DELETE FROM saas_hourly`); err != nil {
		t.Fatal(err)
	}
	check("just upgraded")
	for range 20 {
		report(anywhere())
	}
	for i := 0; ; i++ {
		done, err := s.BackfillSaaSHour(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
		if i%8 == 0 {
			report(anywhere()) // late, on either side of what is filled
			check("partly filled")
		}
	}
	check("filled")
	report(base.Add(3 * time.Hour))
	check("a late report after that")

	// The hourly rows really are what is read: spoil one and it shows.
	if _, err := s.pool.Exec(ctx, `UPDATE saas_hourly SET navigations = navigations + 1000000 WHERE app_id = $1`, app); err != nil {
		t.Fatal(err)
	}
	if rows := saasSums(t, s, app, since, until)["app"]; rows[0].Totals.Navigations < 1000000 {
		t.Fatal("a long period does not read the hourly sums")
	}
}

// Reports recorded while the hours are filled are neither lost nor counted
// twice.
func TestSaaSHourlyFillWithReportsArriving(t *testing.T) {
	s, agent := saasStore(t)
	ctx := context.Background()
	app := saasTestApp(t, s)
	backfillSaaS(t, s)
	t.Cleanup(func() { setHourlyMark(t, s, saasHourlyAll) })
	base := time.Now().UTC().Truncate(time.Hour).Add(-12 * time.Hour)
	record := func(i int) error {
		_, err := s.RecordSaaSBatch(ctx, agent, idgen.New("b-"), "1", []proto.SaaSAggregate{saasAgg(app, base.Add(time.Duration(i%120)*5*time.Minute), 1, 2)})
		return err
	}
	for i := range 120 {
		if err := record(i); err != nil {
			t.Fatal(err)
		}
	}
	setHourlyMark(t, s, "")
	if _, err := s.pool.Exec(ctx, `DELETE FROM saas_hourly`); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 1)
	go func() {
		for i := range 240 {
			if err := record(i * 7); err != nil {
				errs <- err
				return
			}
		}
		errs <- nil
	}()
	backfillSaaS(t, s)
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	var fine, hourly int
	if err := s.pool.QueryRow(ctx, `SELECT (SELECT sum(navigations) FROM saas_samples WHERE app_id = $1), (SELECT sum(navigations) FROM saas_hourly WHERE app_id = $1)`, app).
		Scan(&fine, &hourly); err != nil || fine != 360 || hourly != 360 {
		t.Fatalf("five-minute rows hold %d page loads and the hours %d, want 360 in both (%v)", fine, hourly, err)
	}
}

// Retention and deleting an app take the hourly sums too, and an hour never
// keeps a sum of rows that are partly gone.
func TestSaaSHourlyRetentionAndDelete(t *testing.T) {
	s, agent := saasStore(t)
	ctx := context.Background()
	app := saasTestApp(t, s)
	hour := time.Now().UTC().Truncate(time.Hour).AddDate(0, 0, -30)
	var aggs []proto.SaaSAggregate
	for _, at := range []time.Duration{-5 * time.Minute, 5 * time.Minute, 50 * time.Minute} {
		aggs = append(aggs, saasAgg(app, hour.Add(at), 1, 1))
	}
	if _, err := s.RecordSaaSBatch(ctx, agent, "hr-"+app, "", aggs); err != nil {
		t.Fatal(err)
	}
	count := func(table string) (n int) {
		t.Helper()
		if err := s.pool.QueryRow(ctx, `SELECT coalesce(sum(navigations), 0) FROM `+table+` WHERE app_id = $1`, app).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := s.PruneSaaS(ctx, hour.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if a, b := count("saas_samples"), count("saas_hourly"); a != 2 || b != 2 {
		t.Fatalf("after retention: %d in five-minute rows, %d in hours, want 2 and 2", a, b)
	}
	if err := s.DeleteSaaSApp(ctx, app); err != nil {
		t.Fatal(err)
	}
	if n := count("saas_hourly"); n != 0 {
		t.Fatalf("%d left in the hours after deleting the app", n)
	}
}

func TestSaaSAppScoringIsKept(t *testing.T) {
	s, _ := saasStore(t)
	ctx := context.Background()
	id := saasTestApp(t, s)
	a, err := s.GetSaaSApp(ctx, id)
	if err != nil || a.Scoring != saasmon.DefaultScoring || a.ScoringChangedAt != nil {
		t.Fatalf("a new app: %+v %v", a, err)
	}
	a.Name = "Renamed"
	if a, err = s.UpdateSaaSApp(ctx, a); err != nil || a.ScoringChangedAt != nil {
		t.Fatalf("renaming counts as changing the thresholds: %+v %v", a, err)
	}
	a.Scoring.ErrorRateGood, a.Scoring.WeightTTFB, a.Scoring.WeightLoad = 0.015, 25, 35
	want := a.Scoring
	if a, err = s.UpdateSaaSApp(ctx, a); err != nil || a.Scoring != want || a.ScoringChangedAt == nil {
		t.Fatalf("tuned: %+v %v", a, err)
	}
	at := *a.ScoringChangedAt
	if a, err = s.UpdateSaaSApp(ctx, a); err != nil || a.Scoring != want || !a.ScoringChangedAt.Equal(at) {
		t.Fatalf("saved again unchanged: %+v %v", a, err)
	}
	a.Scoring = saasmon.DefaultScoring
	if _, err = s.UpdateSaaSApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	var stored bool
	if err := s.pool.QueryRow(ctx, `SELECT scoring IS NOT NULL FROM saas_apps WHERE id = $1`, id).Scan(&stored); err != nil || stored {
		t.Fatalf("the defaults are stored as the app's own: %v %v", stored, err)
	}
}
