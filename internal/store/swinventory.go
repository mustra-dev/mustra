package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// PresenceRow is one normalised product on one endpoint, as the inventory
// rollup writes it and the inventory view reads it back.
type PresenceRow struct {
	AgentID          string
	Hostname         string
	OS               string
	Online           bool
	ProductKey       string
	Name             string
	Vendor           string
	Version          string
	Executable       string
	InstallDate      string
	LastUsedReported time.Time // zero when the endpoint reported none
	FirstSeen        time.Time
}

// presenceChanges compares a rollup with what is stored for the endpoint:
// the products to write, by key, and the keys that are gone. An executable
// or install date the endpoint stopped reporting is no change, nor is an
// earlier use; the upsert keeps the stored one.
//
// Compared here and not in SQL, where a join with 800 passed-in rows gets a
// nested loop, 640,000 comparisons, whenever the table's statistics do not
// know the endpoint yet.
func presenceChanges(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, agentID string, rows []PresenceRow) (changed []PresenceRow, gone []string, err error) {
	type storedRow struct {
		PresenceRow
		removed bool
	}
	res, err := q.Query(ctx, `
SELECT product_key, name, vendor, version, executable, install_date, last_used_reported, removed_at IS NOT NULL
FROM software_presence WHERE agent_id = $1`, agentID)
	if err != nil {
		return nil, nil, fmt.Errorf("read software presence: %w", err)
	}
	defer res.Close()
	stored := map[string]storedRow{}
	for res.Next() {
		var p storedRow
		var used *time.Time
		if err := res.Scan(&p.ProductKey, &p.Name, &p.Vendor, &p.Version, &p.Executable, &p.InstallDate, &used, &p.removed); err != nil {
			return nil, nil, fmt.Errorf("scan software presence: %w", err)
		}
		if used != nil {
			p.LastUsedReported = *used
		}
		stored[p.ProductKey] = p
	}
	if err := res.Err(); err != nil {
		return nil, nil, fmt.Errorf("read software presence: %w", err)
	}
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		seen[r.ProductKey] = true
		// Postgres keeps microseconds; a finer time would look later forever.
		r.LastUsedReported = r.LastUsedReported.Truncate(time.Microsecond)
		p, ok := stored[r.ProductKey]
		if !ok || p.removed || p.Name != r.Name || p.Vendor != r.Vendor || p.Version != r.Version ||
			(r.Executable != "" && r.Executable != p.Executable) ||
			(r.InstallDate != "" && r.InstallDate != p.InstallDate) ||
			r.LastUsedReported.After(p.LastUsedReported) {
			changed = append(changed, r)
		}
	}
	for key, p := range stored {
		if !p.removed && !seen[key] {
			gone = append(gone, key)
		}
	}
	slices.SortFunc(changed, func(a, b PresenceRow) int { return strings.Compare(a.ProductKey, b.ProductKey) })
	slices.Sort(gone)
	return changed, gone, nil
}

// UpsertPresence records the products seen on one endpoint in this
// rollup. Everything on the endpoint that is not in rows is marked
// removed; a product that comes back clears removed_at and keeps its
// original first_seen, which is the point of keeping the row at all.
//
// Only rows that are new, changed or gone are written: an endpoint has
// some 800, the rollup runs every fifteen minutes, and between two of them
// almost always none has changed. So last_seen is when a row was last
// written, not when the product was last there; a product is present while
// removed_at is null, however old its last_seen.
func (s *Store) UpsertPresence(ctx context.Context, agentID string, at time.Time, rows []PresenceRow) error {
	// The usual answer is "nothing", and it takes no transaction.
	changed, gone, err := presenceChanges(ctx, s.pool, agentID, rows)
	if err != nil || len(changed)+len(gone) == 0 {
		return err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Locks in one order: this endpoint's rollup, its row, then its
	// products by key. Without the first, a rollup overlapping another (two
	// servers during an upgrade) writes from a comparison the other has
	// made out of date, and the two can deadlock; without the second, so
	// can a rollup and the endpoint's deletion.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('software-presence:' || $1, 0))`, agentID); err != nil {
		return fmt.Errorf("lock software presence: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM agents WHERE agent_id = $1 FOR KEY SHARE`, agentID); err != nil {
		return fmt.Errorf("lock endpoint for software presence: %w", err)
	}
	if changed, gone, err = presenceChanges(ctx, tx, agentID, rows); err != nil {
		return err
	}
	if n := len(changed); n > 0 {
		keys, names, vendors, versions := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		exes, dates, used := make([]string, n), make([]string, n), make([]*time.Time, n)
		for i, r := range changed {
			keys[i], names[i], vendors[i], versions[i], exes[i], dates[i] = r.ProductKey, r.Name, r.Vendor, r.Version, r.Executable, r.InstallDate
			if !r.LastUsedReported.IsZero() {
				used[i] = &r.LastUsedReported
			}
		}
		_, err = tx.Exec(ctx, `
INSERT INTO software_presence (agent_id, product_key, name, vendor, version, executable, install_date, last_used_reported, first_seen, last_seen)
SELECT $1, t.k, t.n, t.v, t.ver, t.e, t.d, t.u, $9, $9
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::timestamptz[]) AS t(k, n, v, ver, e, d, u)
ON CONFLICT (agent_id, product_key) DO UPDATE SET
  name = EXCLUDED.name, vendor = EXCLUDED.vendor, version = EXCLUDED.version,
  executable = CASE WHEN EXCLUDED.executable <> '' THEN EXCLUDED.executable ELSE software_presence.executable END,
  install_date = CASE WHEN EXCLUDED.install_date <> '' THEN EXCLUDED.install_date ELSE software_presence.install_date END,
  last_used_reported = greatest(EXCLUDED.last_used_reported, software_presence.last_used_reported),
  last_seen = EXCLUDED.last_seen, removed_at = NULL`, agentID, keys, names, vendors, versions, exes, dates, used, at)
		if err != nil {
			return fmt.Errorf("upsert software presence: %w", err)
		}
	}
	if len(gone) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE software_presence SET removed_at = $3 WHERE agent_id = $1 AND product_key = ANY($2)`, agentID, gone, at); err != nil {
			return fmt.Errorf("mark removed software: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// presenceKeptOffline is how long an endpoint that went quiet still counts.
// It is retired within hours, but a laptop in a bag has its software, and
// its licences, all the same.
const presenceKeptOffline = 30 * 24 * time.Hour

// goneAgent is GoneAgents as a condition on a row of agents; its parameter is
// presenceKeptOffline.
func goneAgent(param int) string {
	return fmt.Sprintf(`(NOT managed AND NOT coalesce(retired_reason = 'offline' AND retired_at > now() - $%d::interval, false))`, param)
}

// GoneAgents are the endpoints that no longer count as part of the fleet:
// retired by hand, or quiet for longer than presenceKeptOffline. What they
// last reported is kept, and is not something to act on.
func (s *Store) GoneAgents(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `
SELECT agent_id FROM agents
WHERE `+goneAgent(1), presenceKeptOffline)
	if err != nil {
		return nil, fmt.Errorf("list gone agents: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan gone agent: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// EachPresence calls use for every product currently present on every
// endpoint, by product and then by hostname, apart from those retired by
// hand or quiet for longer than that.
//
// A large fleet has over a million of them, so what belongs to the endpoint
// is read once for each and the rows are put in the order of its hostname
// here: joined and sorted by the database, and all held at once, they took
// three times as long.
func (s *Store) EachPresence(ctx context.Context, staleAfter time.Duration, use func(PresenceRow)) error {
	rows, err := s.pool.Query(ctx, `
SELECT a.agent_id, a.hostname, a.os, coalesce(a.last_heartbeat > now() - $1::interval, false)
FROM agents a
WHERE a.managed OR (a.retired_reason = 'offline' AND a.retired_at > now() - $2::interval)
ORDER BY a.hostname, a.agent_id`, staleAfter, presenceKeptOffline)
	if err != nil {
		return fmt.Errorf("list software presence: %w", err)
	}
	defer rows.Close()
	type endpoint struct {
		PresenceRow
		place int // by hostname
	}
	endpoints := map[string]endpoint{}
	for rows.Next() {
		e := endpoint{place: len(endpoints)}
		if err := rows.Scan(&e.AgentID, &e.Hostname, &e.OS, &e.Online); err != nil {
			return fmt.Errorf("scan software presence: %w", err)
		}
		endpoints[e.AgentID] = e
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("list software presence: %w", err)
	}

	rows, err = s.pool.Query(ctx, `
SELECT agent_id, product_key, name, vendor, version, executable, install_date, last_used_reported, first_seen
FROM software_presence WHERE removed_at IS NULL ORDER BY product_key`)
	if err != nil {
		return fmt.Errorf("list software presence: %w", err)
	}
	defer rows.Close()
	var product []PresenceRow
	var places []int
	// flush hands on one product's rows, by hostname.
	flush := func() {
		order := make([]int, len(product))
		for i := range order {
			order[i] = i
		}
		slices.SortFunc(order, func(a, b int) int { return cmp.Compare(places[a], places[b]) })
		for _, i := range order {
			use(product[i])
		}
		product, places = product[:0], places[:0]
	}
	var agent, key, name, vendor, version, exe, date repeatedText
	for rows.Next() {
		var used *time.Time
		var first time.Time
		if err := rows.Scan(&agent, &key, &name, &vendor, &version, &exe, &date, &used, &first); err != nil {
			return fmt.Errorf("scan software presence: %w", err)
		}
		e, ok := endpoints[string(agent)]
		if !ok {
			continue // retired, or enrolled since the endpoints were read
		}
		r := e.PresenceRow
		r.ProductKey, r.Name, r.Vendor, r.Version, r.Executable, r.InstallDate, r.FirstSeen = string(key), string(name), string(vendor), string(version), string(exe), string(date), first
		if used != nil {
			r.LastUsedReported = *used
		}
		if len(product) > 0 && product[0].ProductKey != r.ProductKey {
			flush()
		}
		product, places = append(product, r), append(places, e.place)
	}
	flush()
	return rows.Err()
}

// repeatedText scans text into a new string only when it differs from the
// row before, which in an ordered list of a million it mostly does not.
type repeatedText string

func (t *repeatedText) ScanBytes(b []byte) error {
	if string(b) != string(*t) {
		*t = repeatedText(b)
	}
	return nil
}

// RollupUsageDays recomputes the per-day launch counts for every day from
// since onward from process_events. Days are UTC. Recomputing (rather than
// adding increments) is what makes it safe to run against the 5-minute
// buckets process_events merges new starts into: a bucket that grew since
// the last run is simply counted again at its new size.
func (s *Store) RollupUsageDays(ctx context.Context, since time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
INSERT INTO software_usage_days (agent_id, exe, day, launches)
SELECT agent_id,
       regexp_replace(lower(name), '\.exe$', '') AS exe,
       (at AT TIME ZONE 'UTC')::date AS day,
       sum(count)
FROM process_events
WHERE kind = 'start' AND at >= $1 AND name <> ''
GROUP BY 1, 2, 3
ON CONFLICT (agent_id, exe, day) DO UPDATE SET launches = EXCLUDED.launches`, since)
	if err != nil {
		return 0, fmt.Errorf("rollup usage days: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneUsageDays drops days older than keep.
func (s *Store) PruneUsageDays(ctx context.Context, keep time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM software_usage_days WHERE day < ($1::timestamptz AT TIME ZONE 'UTC')::date`, time.Now().Add(-keep))
	if err != nil {
		return 0, fmt.Errorf("prune usage days: %w", err)
	}
	return tag.RowsAffected(), nil
}

// UsageRow is one endpoint's use of one executable inside a window.
type UsageRow struct {
	AgentID  string
	Exe      string
	DaysUsed int
	Launches int64
	LastDay  time.Time
}

// ListUsage aggregates the rollup over the last windowDays days.
func (s *Store) ListUsage(ctx context.Context, windowDays int) ([]UsageRow, error) {
	rows, err := s.pool.Query(ctx, `
SELECT agent_id, exe, count(*)::int, sum(launches)::bigint, max(day)::timestamptz
FROM software_usage_days
WHERE day >= (now() AT TIME ZONE 'UTC')::date - $1::int
GROUP BY agent_id, exe`, windowDays)
	if err != nil {
		return nil, fmt.Errorf("list usage: %w", err)
	}
	defer rows.Close()
	var out []UsageRow
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.AgentID, &r.Exe, &r.DaysUsed, &r.Launches, &r.LastDay); err != nil {
			return nil, fmt.Errorf("scan usage: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UsageSpan is the first and last day an endpoint reported a process start.
type UsageSpan struct{ First, Last time.Time }

// UsageSpans is the span of every endpoint that has reported any. One that
// has none was never watched: nothing can be said about what it does not use.
func (s *Store) UsageSpans(ctx context.Context) (map[string]UsageSpan, error) {
	rows, err := s.pool.Query(ctx, `
SELECT agent_id, min(day)::timestamp AT TIME ZONE 'UTC', max(day)::timestamp AT TIME ZONE 'UTC'
FROM software_usage_days GROUP BY agent_id`)
	if err != nil {
		return nil, fmt.Errorf("usage spans: %w", err)
	}
	defer rows.Close()
	out := map[string]UsageSpan{}
	for rows.Next() {
		var id string
		var u UsageSpan
		if err := rows.Scan(&id, &u.First, &u.Last); err != nil {
			return nil, fmt.Errorf("scan usage span: %w", err)
		}
		out[id] = u
	}
	return out, rows.Err()
}

// UsageHistoryDays is how many days of rollup exist at all — the most any
// window can really cover. 0 before the first rollup.
func (s *Store) UsageHistoryDays(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT coalesce(((now() AT TIME ZONE 'UTC')::date - min(day)) + 1, 0) FROM software_usage_days`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("usage history days: %w", err)
	}
	return n, nil
}

// UsageDayCount is how many endpoints launched any of a set of executables
// on one day.
type UsageDayCount struct {
	Day      string `json:"day"`
	Devices  int    `json:"devices"`
	Launches int64  `json:"launches"`
}

// UsageHistory is the per-day device count for a product's executables,
// optionally on one endpoint.
func (s *Store) UsageHistory(ctx context.Context, exes []string, agentID string, windowDays int) ([]UsageDayCount, error) {
	rows, err := s.pool.Query(ctx, `
SELECT to_char(day, 'YYYY-MM-DD'), count(DISTINCT agent_id)::int, sum(launches)::bigint
FROM software_usage_days
WHERE exe = ANY($1) AND day >= (now() AT TIME ZONE 'UTC')::date - $2::int AND ($3 = '' OR agent_id = $3)
GROUP BY day ORDER BY day`, exes, windowDays, agentID)
	if err != nil {
		return nil, fmt.Errorf("usage history: %w", err)
	}
	defer rows.Close()
	out := []UsageDayCount{}
	for rows.Next() {
		var r UsageDayCount
		if err := rows.Scan(&r.Day, &r.Devices, &r.Launches); err != nil {
			return nil, fmt.Errorf("scan usage history: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TrackedProduct is a product an operator has chosen to watch and price.
type TrackedProduct struct {
	ID               string    `json:"id"`
	ProductKey       string    `json:"product_key"`
	Name             string    `json:"name"`
	Vendor           string    `json:"vendor"`
	Executables      []string  `json:"executables"`
	CostPerSeatCents int64     `json:"cost_per_seat_cents"`
	Currency         string    `json:"currency"`
	PackageID        string    `json:"package_id"`
	Notes            string    `json:"notes"`
	CreatedBy        string    `json:"created_by" api:"readonly"`
	CreatedAt        time.Time `json:"created_at" api:"readonly"`
	UpdatedAt        time.Time `json:"updated_at" api:"readonly"`
}

const trackedProductColumns = `id, product_key, name, vendor, executables, cost_per_seat_cents, currency, package_id, notes, created_by, created_at, updated_at`

func scanTrackedProduct(row interface{ Scan(...any) error }) (TrackedProduct, error) {
	var t TrackedProduct
	err := row.Scan(&t.ID, &t.ProductKey, &t.Name, &t.Vendor, &t.Executables, &t.CostPerSeatCents, &t.Currency, &t.PackageID, &t.Notes, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	if t.Executables == nil {
		t.Executables = []string{}
	}
	return t, err
}

func (s *Store) ListTrackedProducts(ctx context.Context) ([]TrackedProduct, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+trackedProductColumns+` FROM tracked_products ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list tracked products: %w", err)
	}
	defer rows.Close()
	out := []TrackedProduct{}
	for rows.Next() {
		t, err := scanTrackedProduct(rows)
		if err != nil {
			return nil, fmt.Errorf("scan tracked product: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetTrackedProduct(ctx context.Context, id string) (*TrackedProduct, error) {
	t, err := scanTrackedProduct(s.pool.QueryRow(ctx, `SELECT `+trackedProductColumns+` FROM tracked_products WHERE id = $1 OR product_key = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get tracked product: %w", err)
	}
	return &t, nil
}

func (s *Store) UpsertTrackedProduct(ctx context.Context, t TrackedProduct) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO tracked_products (`+trackedProductColumns+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now(),now())
		ON CONFLICT (id) DO UPDATE SET product_key=EXCLUDED.product_key, name=EXCLUDED.name, vendor=EXCLUDED.vendor, executables=EXCLUDED.executables,
		cost_per_seat_cents=EXCLUDED.cost_per_seat_cents, currency=EXCLUDED.currency, package_id=EXCLUDED.package_id, notes=EXCLUDED.notes, updated_at=now()`,
		t.ID, t.ProductKey, t.Name, t.Vendor, t.Executables, t.CostPerSeatCents, t.Currency, t.PackageID, t.Notes, t.CreatedBy)
	if err != nil {
		return fmt.Errorf("upsert tracked product: %w", err)
	}
	return nil
}

func (s *Store) DeleteTrackedProduct(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM tracked_products WHERE id = $1`, id)
	return err
}
