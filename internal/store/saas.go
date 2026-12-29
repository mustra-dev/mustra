package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/saasmon"
)

// SaaS experience monitoring: the app library, the measurements, and the
// packaged browser extension.

// SaaSApp is one app of the library.
type SaaSApp struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	// Builtin marks an app the server seeded; it can be edited and
	// deleted like any other.
	Builtin bool `json:"builtin" api:"readonly"`
	// Scoring is the thresholds and weights the app is scored with.
	Scoring saasmon.Scoring `json:"scoring"`
	// ScoringChangedAt is when Scoring was last edited; nil if never.
	ScoringChangedAt *time.Time `json:"-"`

	CreatedAt time.Time `json:"created_at" api:"readonly"`
	UpdatedAt time.Time `json:"updated_at" api:"readonly"`
}

// ErrSaaSAppNotFound is an app ID the library does not have.
var ErrSaaSAppNotFound = errors.New("no such app")

const saasAppColumns = `id, name, domains, builtin, scoring, scoring_changed_at, created_at, updated_at`

// saasScoringArg is a scoring as its column holds it: NULL for the defaults,
// so an app nobody tuned follows them. The zero value means the defaults too.
func saasScoringArg(sc saasmon.Scoring) any {
	if sc == (saasmon.Scoring{}) || sc == saasmon.DefaultScoring {
		return nil
	}
	return sc
}

func saasScoringOrDefault(sc *saasmon.Scoring) saasmon.Scoring {
	if sc == nil {
		return saasmon.DefaultScoring
	}
	return *sc
}

func scanSaaSApp(row pgx.Row) (SaaSApp, error) {
	var a SaaSApp
	var sc *saasmon.Scoring
	err := row.Scan(&a.ID, &a.Name, &a.Domains, &a.Builtin, &sc, &a.ScoringChangedAt, &a.CreatedAt, &a.UpdatedAt)
	a.Scoring = saasScoringOrDefault(sc)
	if a.Domains == nil {
		a.Domains = []string{}
	}
	return a, err
}

// ListSaaSApps returns the library by name.
func (s *Store) ListSaaSApps(ctx context.Context) ([]SaaSApp, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+saasAppColumns+` FROM saas_apps ORDER BY lower(name), id`)
	if err != nil {
		return nil, fmt.Errorf("list saas apps: %w", err)
	}
	defer rows.Close()
	out := []SaaSApp{}
	for rows.Next() {
		a, err := scanSaaSApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetSaaSApp returns one app, or ErrSaaSAppNotFound.
func (s *Store) GetSaaSApp(ctx context.Context, id string) (SaaSApp, error) {
	a, err := scanSaaSApp(s.pool.QueryRow(ctx, `SELECT `+saasAppColumns+` FROM saas_apps WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrSaaSAppNotFound
	}
	return a, err
}

// CreateSaaSApp adds an app. It fails if the ID is taken.
func (s *Store) CreateSaaSApp(ctx context.Context, a SaaSApp) (SaaSApp, error) {
	return scanSaaSApp(s.pool.QueryRow(ctx, `
INSERT INTO saas_apps (id, name, domains, scoring) VALUES ($1, $2, $3, $4)
RETURNING `+saasAppColumns, a.ID, a.Name, a.Domains, saasScoringArg(a.Scoring)))
}

// UpdateSaaSApp replaces an app's name, domains and scoring.
func (s *Store) UpdateSaaSApp(ctx context.Context, a SaaSApp) (SaaSApp, error) {
	out, err := scanSaaSApp(s.pool.QueryRow(ctx, `
UPDATE saas_apps SET name = $2, domains = $3, updated_at = now(), scoring = $4,
    scoring_changed_at = CASE WHEN scoring IS DISTINCT FROM $4 THEN now() ELSE scoring_changed_at END
 WHERE id = $1
RETURNING `+saasAppColumns, a.ID, a.Name, a.Domains, saasScoringArg(a.Scoring)))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrSaaSAppNotFound
	}
	return out, err
}

// DeleteSaaSApp removes an app and its measurements: an app taken out of
// the library is no longer measured, and what was measured of it goes too.
func (s *Store) DeleteSaaSApp(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM saas_apps WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete saas app: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrSaaSAppNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM saas_samples WHERE app_id = $1`, id); err != nil {
		return fmt.Errorf("delete saas samples: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM saas_hourly WHERE app_id = $1`, id); err != nil {
		return fmt.Errorf("delete saas hourly sums: %w", err)
	}
	return tx.Commit(ctx)
}

func int32s(v []int) []int32 {
	out := make([]int32, len(v))
	for i, x := range v {
		out[i] = int32(x)
	}
	return out
}

// histSum is an element-wise sum of two equal-length int arrays.
const histSum = `ARRAY(SELECT coalesce(a, 0) + coalesce(b, 0) FROM unnest(cur.%[1]s, EXCLUDED.%[1]s) WITH ORDINALITY AS t(a, b, i) ORDER BY i)`

// saasUpsert adds one aggregate into saas_samples or saas_hourly.
func saasUpsert(table string) string {
	return `
INSERT INTO ` + table + ` AS cur (agent_id, app_id, browser, window_start, navigations, ttfb_hist, dcl_hist, load_hist,
                          nav_4xx, nav_5xx, nav_failed, requests, req_4xx, req_5xx, req_failed, js_errors, route_changes, route_hist)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
ON CONFLICT (agent_id, app_id, browser, window_start) DO UPDATE SET
    navigations = cur.navigations + EXCLUDED.navigations,
    ttfb_hist   = ` + fmt.Sprintf(histSum, "ttfb_hist") + `,
    dcl_hist    = ` + fmt.Sprintf(histSum, "dcl_hist") + `,
    load_hist   = ` + fmt.Sprintf(histSum, "load_hist") + `,
    nav_4xx     = cur.nav_4xx + EXCLUDED.nav_4xx,
    nav_5xx     = cur.nav_5xx + EXCLUDED.nav_5xx,
    nav_failed  = cur.nav_failed + EXCLUDED.nav_failed,
    requests    = cur.requests + EXCLUDED.requests,
    req_4xx     = cur.req_4xx + EXCLUDED.req_4xx,
    req_5xx     = cur.req_5xx + EXCLUDED.req_5xx,
    req_failed  = cur.req_failed + EXCLUDED.req_failed,
    js_errors   = cur.js_errors + EXCLUDED.js_errors,
    route_changes = cur.route_changes + EXCLUDED.route_changes,
    route_hist  = ` + fmt.Sprintf(histSum, "route_hist")
}

var saasUpsertSample, saasUpsertHour = saasUpsert("saas_samples"), saasUpsert("saas_hourly")

// RecordSaaSBatch adds a batch of validated aggregates. A batch already
// recorded (a redelivery after the ack was lost) changes nothing; applied
// reports which it was.
func (s *Store) RecordSaaSBatch(ctx context.Context, agentID, batchID, extVersion string, aggs []proto.SaaSAggregate) (applied bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if batchID != "" {
		tag, err := tx.Exec(ctx, `INSERT INTO saas_batches (agent_id, batch_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, agentID, batchID)
		if err != nil {
			return false, fmt.Errorf("record saas batch: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return false, nil
		}
	}
	batch := &pgx.Batch{}
	for _, a := range aggs {
		// The hour is added to here rather than summed up later, so a report
		// that arrives days late is in it like any other.
		add := func(sql string, at time.Time) {
			batch.Queue(sql, agentID, a.App, a.Browser, at, a.Navigations,
				int32s(a.TTFBHist), int32s(a.DCLHist), int32s(a.LoadHist),
				a.Nav4xx, a.Nav5xx, a.NavFailed, a.Requests, a.Req4xx, a.Req5xx, a.ReqFailed, a.JSErrors, a.RouteChanges, int32s(a.RouteHist))
		}
		add(saasUpsertSample, a.WindowStart.UTC())
		add(saasUpsertHour, a.WindowStart.UTC().Truncate(time.Hour))
	}
	batch.Queue(`
INSERT INTO saas_endpoints (agent_id, extension_version, last_report_at) VALUES ($1, $2, now())
ON CONFLICT (agent_id) DO UPDATE SET
    extension_version = CASE WHEN EXCLUDED.extension_version <> '' THEN EXCLUDED.extension_version ELSE saas_endpoints.extension_version END,
    last_report_at = now()`, agentID, extVersion)
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return false, fmt.Errorf("record saas samples: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// SaaSGroupBy is what a rollup sums per.
type SaaSGroupBy string

const (
	SaaSByApp    SaaSGroupBy = "app"
	SaaSByAgent  SaaSGroupBy = "agent"
	SaaSByBucket SaaSGroupBy = "bucket"
	// SaaSByAppSite is per app and the site its endpoints report.
	SaaSByAppSite SaaSGroupBy = "app_site"
)

// SaaSRollupQuery selects and groups samples.
type SaaSRollupQuery struct {
	Since, Until  time.Time
	AppID         string // "" = every app
	AgentID       string // "" = every endpoint
	GroupBy       SaaSGroupBy
	BucketSeconds int // for SaaSByBucket
}

// SaaSRollupRow is one group's sums.
type SaaSRollupRow struct {
	Key       string    // app ID or agent ID
	Site      string    // for SaaSByAppSite
	Bucket    time.Time // for SaaSByBucket
	Endpoints int
	Totals    saasmon.Totals
}

// SaaSRollup sums histograms and counters per group, in the database: the
// histograms are added element by element by unnesting them side by side.
// Whole hours come from saas_hourly and the ends of the period from the
// five-minute rows; the sums are the same as from five-minute rows alone.
func (s *Store) SaaSRollup(ctx context.Context, q SaaSRollupQuery) ([]SaaSRollupRow, error) {
	var key, join string
	switch q.GroupBy {
	case SaaSByAppSite:
		// Newline, which no app ID holds, keeps the two apart.
		key = `s.app_id || E'\n' || ag.site`
		join = `JOIN agents ag ON ag.agent_id = s.agent_id`
	case SaaSByApp:
		key = `s.app_id`
	case SaaSByAgent:
		key = `s.agent_id`
	case SaaSByBucket:
		if q.BucketSeconds < proto.SaaSWindowSeconds {
			q.BucketSeconds = proto.SaaSWindowSeconds
		}
		key = `''`
	default:
		return nil, fmt.Errorf("unknown grouping %q", q.GroupBy)
	}
	bucket := `to_timestamp(floor(extract(epoch FROM s.window_start) / $5) * $5)`
	bucketSeconds := q.BucketSeconds
	if q.GroupBy != SaaSByBucket {
		// One bucket covering the whole range.
		bucketSeconds = int(q.Until.Sub(time.Unix(0, 0)).Seconds()) + 1
	}
	// Hours are summed from hoursFrom to hoursTo; equal means none.
	hoursFrom, hoursTo := q.Until, q.Until
	if q.GroupBy != SaaSByBucket || bucketSeconds%3600 == 0 {
		complete, ok, err := s.saasHourlyFrom(ctx)
		if err != nil {
			return nil, err
		}
		if ok {
			from := q.Since
			if complete.After(from) {
				from = complete
			}
			from = from.UTC().Add(time.Hour - 1).Truncate(time.Hour)
			if to := q.Until.UTC().Truncate(time.Hour); from.Before(to) {
				hoursFrom, hoursTo = from, to
			}
		}
	}
	part := func(table, from, to string) string {
		return `SELECT agent_id, app_id, window_start, ttfb_hist, dcl_hist, load_hist, route_hist,
       navigations, nav_4xx, nav_5xx, nav_failed, requests, req_4xx, req_5xx, req_failed, js_errors, route_changes
  FROM ` + table + ` WHERE window_start >= ` + from + ` AND window_start < ` + to + `
   AND ($3 = '' OR app_id = $3) AND ($4 = '' OR agent_id = $4)`
	}
	// Summed per endpoint first, then over them: counting distinct endpoints
	// in one step would sort every row sixteen times over, on disk.
	var inner, outer string
	for i, c := range []string{"navigations", "nav_4xx", "nav_5xx", "nav_failed", "requests", "req_4xx", "req_5xx", "req_failed", "js_errors", "route_changes"} {
		if i > 0 {
			inner, outer = inner+", ", outer+", "
		}
		inner += `sum(s.` + c + `) FILTER (WHERE h.i = 1) AS ` + c
		outer += `coalesce(sum(` + c + `), 0)::bigint`
	}
	inner += `, sum(h.t) AS t, sum(h.d) AS d, sum(h.l) AS l, sum(h.r) AS r`
	outer += `, coalesce(sum(t), 0)::bigint, coalesce(sum(d), 0)::bigint, coalesce(sum(l), 0)::bigint, coalesce(sum(r), 0)::bigint`
	sql := `
WITH s AS (
` + part("saas_samples", "$1", "$6") + `
UNION ALL
` + part("saas_hourly", "$6", "$7") + `
UNION ALL
` + part("saas_samples", "$7", "$2") + `)
SELECT k, bucket, i, count(*), ` + outer + `
  FROM (SELECT ` + key + ` AS k, ` + bucket + ` AS bucket, h.i, s.agent_id, ` + inner + `
          FROM s
          JOIN saas_apps a ON a.id = s.app_id ` + join + `,
               unnest(s.ttfb_hist, s.dcl_hist, s.load_hist, s.route_hist) WITH ORDINALITY AS h(t, d, l, r, i)
         GROUP BY 1, 2, 3, 4) x
 GROUP BY 1, 2, 3
 ORDER BY 1, 2, 3`
	rows, err := s.pool.Query(ctx, sql, q.Since, q.Until, q.AppID, q.AgentID, bucketSeconds, hoursFrom, hoursTo)
	if err != nil {
		return nil, fmt.Errorf("saas rollup: %w", err)
	}
	defer rows.Close()
	var out []SaaSRollupRow
	index := map[string]int{}
	for rows.Next() {
		var (
			k                                        string
			b                                        time.Time
			i                                        int
			endpoints                                int
			nav, n4, n5, nf, req, r4, r5, rf, js, tt int64
			dd, ll, route, rr                        int64
		)
		if err := rows.Scan(&k, &b, &i, &endpoints, &nav, &n4, &n5, &nf, &req, &r4, &r5, &rf, &js, &route, &tt, &dd, &ll, &rr); err != nil {
			return nil, err
		}
		id := k + "|" + b.UTC().Format(time.RFC3339)
		pos, ok := index[id]
		if !ok {
			pos = len(out)
			index[id] = pos
			row := SaaSRollupRow{Key: k, Endpoints: endpoints, Totals: saasmon.Totals{
				TTFBHist: make([]int64, proto.SaaSHistogramLen), DCLHist: make([]int64, proto.SaaSHistogramLen), LoadHist: make([]int64, proto.SaaSHistogramLen), RouteHist: make([]int64, proto.SaaSHistogramLen)}}
			if q.GroupBy == SaaSByBucket {
				row.Bucket = b.UTC()
			}
			if q.GroupBy == SaaSByAppSite {
				row.Key, row.Site, _ = strings.Cut(k, "\n")
			}
			out = append(out, row)
		}
		r := &out[pos]
		if i == 1 {
			r.Totals.Navigations, r.Totals.Nav4xx, r.Totals.Nav5xx, r.Totals.NavFailed = nav, n4, n5, nf
			r.Totals.Requests, r.Totals.Req4xx, r.Totals.Req5xx, r.Totals.ReqFailed, r.Totals.JSErrors = req, r4, r5, rf, js
			r.Totals.RouteChanges = route
		}
		if i >= 1 && i <= proto.SaaSHistogramLen {
			r.Totals.TTFBHist[i-1], r.Totals.DCLHist[i-1], r.Totals.LoadHist[i-1], r.Totals.RouteHist[i-1] = tt, dd, ll, rr
		}
	}
	return out, rows.Err()
}

// settingSaaSHourly says which hours of saas_hourly are whole: those from
// this time on, or saasHourlyAll. Absent until the first hour is filled.
const (
	settingSaaSHourly = "migration.saas_hourly"
	saasHourlyAll     = "all"
)

// saasHourlyFrom is the first hour saas_hourly can be read for; ok is false
// while there is none.
func (s *Store) saasHourlyFrom(ctx context.Context) (from time.Time, ok bool, err error) {
	v, err := s.GetSetting(ctx, settingSaaSHourly)
	if err != nil || v == "" {
		return from, false, err
	}
	if v == saasHourlyAll {
		return from, true, nil
	}
	from, err = time.Parse(time.RFC3339, v)
	return from, err == nil, err
}

// BackfillSaaSHour sums the newest hour that has five-minute rows from
// before saas_hourly existed, and reports done once none is left. Newest
// first, since those are the hours people look at.
func (s *Store) BackfillSaaSHour(ctx context.Context) (done bool, err error) {
	if v, err := s.GetSetting(ctx, settingSaaSHourly); err != nil || v == saasHourlyAll {
		return err == nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	// Reports wait for this one hour: one landing between the sum and its
	// insert would be counted twice or not at all. Readers do not wait.
	// Compiling the query would take longer than running it, with the lock held.
	for _, set := range []string{`SET LOCAL lock_timeout = '5s'`, `SET LOCAL jit = off`} {
		if _, err := tx.Exec(ctx, set); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE saas_samples IN SHARE MODE`); err != nil {
		return false, fmt.Errorf("lock saas samples: %w", err)
	}
	var newest *time.Time
	if err := tx.QueryRow(ctx, `
SELECT max(window_start) FROM saas_samples
 WHERE window_start < coalesce((SELECT value::timestamptz FROM settings WHERE key = $1 AND value NOT IN ('', $2)), 'infinity')`,
		settingSaaSHourly, saasHourlyAll).Scan(&newest); err != nil {
		return false, fmt.Errorf("find saas hour: %w", err)
	}
	mark := saasHourlyAll
	if newest != nil {
		hour := newest.UTC().Truncate(time.Hour)
		mark = hour.Format(time.RFC3339)
		// Late reports may have started the hour's row; the five-minute rows
		// have those too.
		if _, err := tx.Exec(ctx, `DELETE FROM saas_hourly WHERE window_start = $1`, hour); err != nil {
			return false, fmt.Errorf("clear saas hour: %w", err)
		}
		if _, err := tx.Exec(ctx, saasFillHour, hour, hour.Add(time.Hour)); err != nil {
			return false, fmt.Errorf("sum saas hour: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, 'schema')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, settingSaaSHourly, mark); err != nil {
		return false, fmt.Errorf("mark saas hour: %w", err)
	}
	return newest == nil, tx.Commit(ctx)
}

// saasFillHour sums $1 to $2 into its hour. Sums are capped at the column's
// size: one endpoint's absurd counts must not stop every hour before it.
var saasFillHour = func() string {
	counters := []string{"navigations", "nav_4xx", "nav_5xx", "nav_failed", "requests", "req_4xx", "req_5xx", "req_failed", "js_errors", "route_changes"}
	var sums, firsts string
	for _, c := range counters {
		sums += `, sum(s.` + c + `) AS ` + c
		firsts += `, least(max(` + c + `), 2147483647)`
	}
	hist := func(c string) string { return `array_agg(least(` + c + `, 2147483647)::int ORDER BY i)` }
	return `
INSERT INTO saas_hourly (agent_id, app_id, browser, window_start, ttfb_hist, dcl_hist, load_hist, route_hist, ` + strings.Join(counters, ", ") + `)
SELECT agent_id, app_id, browser, $1, ` + hist("t") + `, ` + hist("d") + `, ` + hist("l") + `, ` + hist("r") + firsts + `
  FROM (SELECT s.agent_id, s.app_id, s.browser, h.i, sum(h.t) AS t, sum(h.d) AS d, sum(h.l) AS l, coalesce(sum(h.r), 0) AS r` + sums + `
          FROM saas_samples s, unnest(s.ttfb_hist, s.dcl_hist, s.load_hist, s.route_hist) WITH ORDINALITY AS h(t, d, l, r, i)
         WHERE s.window_start >= $1 AND s.window_start < $2
         GROUP BY 1, 2, 3, 4) x
 GROUP BY agent_id, app_id, browser`
}()

// SaaSEndpoint is one endpoint's extension as its last report described it.
type SaaSEndpoint struct {
	AgentID          string    `json:"agent_id"`
	ExtensionVersion string    `json:"extension_version"`
	LastReportAt     time.Time `json:"last_report_at"`
}

// ListSaaSEndpoints returns every endpoint that has reported.
func (s *Store) ListSaaSEndpoints(ctx context.Context) ([]SaaSEndpoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, extension_version, last_report_at FROM saas_endpoints ORDER BY agent_id`)
	if err != nil {
		return nil, fmt.Errorf("list saas endpoints: %w", err)
	}
	defer rows.Close()
	out := []SaaSEndpoint{}
	for rows.Next() {
		var e SaaSEndpoint
		if err := rows.Scan(&e.AgentID, &e.ExtensionVersion, &e.LastReportAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneSaaS deletes samples older than before, the batch IDs that only
// matter while a redelivery is possible, and endpoints silent since before.
func (s *Store) PruneSaaS(ctx context.Context, before time.Time) (int64, error) {
	// Whole hours only, so an hour's sum never outlives part of its rows.
	before = before.UTC().Truncate(time.Hour)
	tag, err := s.pool.Exec(ctx, `DELETE FROM saas_samples WHERE window_start < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("prune saas samples: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM saas_hourly WHERE window_start < $1`, before); err != nil {
		return 0, fmt.Errorf("prune saas hourly sums: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM saas_batches WHERE received_at < $1`, before); err != nil {
		return 0, fmt.Errorf("prune saas batches: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM saas_endpoints WHERE last_report_at < $1`, before); err != nil {
		return 0, fmt.Errorf("prune saas endpoints: %w", err)
	}
	return tag.RowsAffected(), nil
}

// SaaSExtension describes the uploaded extension package.
type SaaSExtension struct {
	ExtensionID string    `json:"extension_id"`
	Version     string    `json:"version"`
	Name        string    `json:"name"`
	SHA256      string    `json:"sha256"`
	Size        int       `json:"size"`
	UploadedAt  time.Time `json:"uploaded_at"`
	UploadedBy  string    `json:"uploaded_by"`
}

// PutSaaSExtension replaces the stored package.
func (s *Store) PutSaaSExtension(ctx context.Context, meta SaaSExtension, crx []byte) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO saas_extension (id, extension_id, version, name, sha256, crx, uploaded_at, uploaded_by)
VALUES (1, $1, $2, $3, $4, $5, now(), $6)
ON CONFLICT (id) DO UPDATE SET extension_id = EXCLUDED.extension_id, version = EXCLUDED.version, name = EXCLUDED.name,
    sha256 = EXCLUDED.sha256, crx = EXCLUDED.crx, uploaded_at = now(), uploaded_by = EXCLUDED.uploaded_by`,
		meta.ExtensionID, meta.Version, meta.Name, meta.SHA256, crx, meta.UploadedBy)
	if err != nil {
		return fmt.Errorf("store saas extension: %w", err)
	}
	return nil
}

// GetSaaSExtension returns the package's description, and its bytes when
// withData is set; nil when none was uploaded.
func (s *Store) GetSaaSExtension(ctx context.Context, withData bool) (*SaaSExtension, []byte, error) {
	var m SaaSExtension
	var crx []byte
	data := `NULL::bytea`
	if withData {
		data = `crx`
	}
	err := s.pool.QueryRow(ctx, `SELECT extension_id, version, name, sha256, length(crx), uploaded_at, uploaded_by, `+data+` FROM saas_extension WHERE id = 1`).
		Scan(&m.ExtensionID, &m.Version, &m.Name, &m.SHA256, &m.Size, &m.UploadedAt, &m.UploadedBy, &crx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get saas extension: %w", err)
	}
	return &m, crx, nil
}

// DeleteSaaSExtension removes the stored package.
func (s *Store) DeleteSaaSExtension(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM saas_extension WHERE id = 1`)
	return err
}
