package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// UpsertSensorData records an answer the server just got from an endpoint as
// its latest snapshot for a sensor, overwriting whatever was cached before.
// Snapshots from the agent stream go through RecordSensorSnapshot.
func (s *Store) UpsertSensorData(ctx context.Context, agentID, sensor string, collectedAt time.Time, data []byte) error {
	const q = `
INSERT INTO agent_sensor_data (agent_id, sensor, collected_at, data)
VALUES ($1, $2, $3, $4)
ON CONFLICT (agent_id, sensor) DO UPDATE SET
    collected_at = EXCLUDED.collected_at,
    data = EXCLUDED.data`
	if _, err := s.pool.Exec(ctx, q, agentID, sensor, collectedAt, data); err != nil {
		return fmt.Errorf("upsert sensor data: %w", err)
	}
	return nil
}

// streamNewer is true when the stored row (its stream_at, the first operand)
// came from a later message than one that entered the stream at the second. A mark in the
// database's future is not believed: it was left by a broker whose clock
// was wrong, and honouring it would refuse every snapshot until then.
const streamNewer = `(%[1]s IS NOT NULL AND %[1]s > %[2]s AND %[1]s <= now() + interval '1 minute')`

// RecordSensorSnapshot records a snapshot that arrived over the agent stream
// at streamAt, unless a later one is already stored: a message the server
// did not acknowledge (it was stopped, or lost the broker) is delivered
// again after newer ones. stored is false when it was superseded.
//
// The order is the broker's, not collected_at: that is the endpoint's clock,
// and one set back an hour would have its snapshots refused for an hour.
func (s *Store) RecordSensorSnapshot(ctx context.Context, agentID, sensor string, collectedAt, streamAt time.Time, data []byte) (stored bool, err error) {
	return recordSensorSnapshot(ctx, s.pool, agentID, sensor, collectedAt, streamAt, data)
}

func recordSensorSnapshot(ctx context.Context, db interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}, agentID, sensor string, collectedAt, streamAt time.Time, data []byte) (stored bool, err error) {
	q := `
INSERT INTO agent_sensor_data (agent_id, sensor, collected_at, data, stream_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, sensor) DO UPDATE SET
    collected_at = EXCLUDED.collected_at,
    data = EXCLUDED.data,
    stream_at = EXCLUDED.stream_at
WHERE NOT ` + fmt.Sprintf(streamNewer, "agent_sensor_data.stream_at", "EXCLUDED.stream_at")
	tag, err := db.Exec(ctx, q, agentID, sensor, collectedAt, storableJSON(data), streamAt)
	if err != nil {
		return false, fmt.Errorf("record sensor snapshot: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// SensorSuperseded reports whether RecordSensorSnapshot would refuse a
// snapshot that entered the stream at streamAt.
func (s *Store) SensorSuperseded(ctx context.Context, agentID, sensor string, streamAt time.Time) (bool, error) {
	var superseded bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agent_sensor_data WHERE agent_id = $1 AND sensor = $2 AND `+
		fmt.Sprintf(streamNewer, "stream_at", "$3::timestamptz")+`)`, agentID, sensor, streamAt).Scan(&superseded)
	if err != nil {
		return false, fmt.Errorf("sensor superseded: %w", err)
	}
	return superseded, nil
}

// SensorRecord is the cached snapshot for one (agent, sensor) pair.
type SensorRecord struct {
	AgentID     string
	Sensor      string
	CollectedAt time.Time
	Data        []byte // raw JSON, shape depends on Sensor
}

// GetSensorData returns the cached snapshot for one agent's sensor, or nil
// if nothing has been collected yet.
func (s *Store) GetSensorData(ctx context.Context, agentID, sensor string) (*SensorRecord, error) {
	row := s.pool.QueryRow(ctx, `SELECT agent_id, sensor, collected_at, data FROM agent_sensor_data WHERE agent_id = $1 AND sensor = $2`, agentID, sensor)
	var r SensorRecord
	if err := row.Scan(&r.AgentID, &r.Sensor, &r.CollectedAt, &r.Data); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get sensor data: %w", err)
	}
	return &r, nil
}

// ListSensorDataForAgents returns the cached snapshots of some sensors on some
// endpoints.
func (s *Store) ListSensorDataForAgents(ctx context.Context, agentIDs, sensors []string) ([]SensorRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, sensor, collected_at, data FROM agent_sensor_data
		WHERE agent_id = ANY($1) AND sensor = ANY($2)`, agentIDs, sensors)
	if err != nil {
		return nil, fmt.Errorf("list sensor data for agents: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SensorRecord])
}

// AgentSensorRow is one agent's cached snapshot for a sensor, joined with
// enough inventory context (hostname/OS/platform/site) to render a
// fleet-wide summary — what the Patches tab's "which devices are missing
// which patches" view needs, and what the vulnerability scanner needs
// Platform for (OS is runtime.GOOS — "linux" — not specific enough to map
// to an OSV ecosystem; Platform is the actual distro, "debian"/"ubuntu").
type AgentSensorRow struct {
	AgentID         string
	Hostname        string
	OS              string
	Platform        string
	PlatformVersion string
	Site            string
	CollectedAt     time.Time
	Data            []byte
}

// ListSensorDataForSensor returns every agent's latest cached snapshot for
// one sensor kind, across the whole fleet — used to build the Patches
// tab's per-OS/per-patch aggregate view and the vulnerability scanner's
// per-ecosystem package matching, without a live query.
func (s *Store) ListSensorDataForSensor(ctx context.Context, sensor string) ([]AgentSensorRow, error) {
	const q = `
SELECT a.agent_id, a.hostname, a.os, a.platform, coalesce(a.platform_version, ''), a.site, d.collected_at, d.data
FROM agent_sensor_data d JOIN agents a ON a.agent_id = d.agent_id
WHERE d.sensor = $1
ORDER BY a.hostname`
	rows, err := s.pool.Query(ctx, q, sensor)
	if err != nil {
		return nil, fmt.Errorf("list sensor data for sensor: %w", err)
	}
	defer rows.Close()
	var out []AgentSensorRow
	for rows.Next() {
		var r AgentSensorRow
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.OS, &r.Platform, &r.PlatformVersion, &r.Site, &r.CollectedAt, &r.Data); err != nil {
			return nil, fmt.Errorf("scan agent sensor row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SensorVersion identifies one endpoint's stored snapshot of a sensor
// without reading it: Version changes whenever the row is written.
type SensorVersion struct {
	AgentID         string
	Hostname        string
	OS              string
	Platform        string
	PlatformVersion string
	Site            string
	CollectedAt     time.Time
	Version         uint32
}

// ListSensorVersions is ListSensorDataForSensor without the data, for a
// caller that keeps what it decoded and only wants to know what changed.
func (s *Store) ListSensorVersions(ctx context.Context, sensor string) ([]SensorVersion, error) {
	// xmin, the transaction that wrote the row, and not collected_at: that
	// is the endpoint's clock, and two snapshots can carry the same time.
	rows, err := s.pool.Query(ctx, `
SELECT a.agent_id, a.hostname, a.os, a.platform, coalesce(a.platform_version, ''), a.site, d.collected_at, d.xmin
FROM agent_sensor_data d JOIN agents a ON a.agent_id = d.agent_id
WHERE d.sensor = $1
ORDER BY a.hostname, a.agent_id`, sensor)
	if err != nil {
		return nil, fmt.Errorf("list sensor versions: %w", err)
	}
	defer rows.Close()
	var out []SensorVersion
	for rows.Next() {
		var r SensorVersion
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.OS, &r.Platform, &r.PlatformVersion, &r.Site, &r.CollectedAt, &r.Version); err != nil {
			return nil, fmt.Errorf("scan sensor version: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SensorSnapshot is a stored snapshot and the version it was read at.
type SensorSnapshot struct {
	CollectedAt time.Time
	Version     uint32
	Data        []byte
}

// SensorSnapshots reads the named endpoints' snapshots of one sensor.
func (s *Store) SensorSnapshots(ctx context.Context, sensor string, agentIDs []string) (map[string]SensorSnapshot, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, collected_at, xmin, data FROM agent_sensor_data
WHERE sensor = $1 AND agent_id = ANY($2)`, sensor, agentIDs)
	if err != nil {
		return nil, fmt.Errorf("read sensor snapshots: %w", err)
	}
	defer rows.Close()
	out := make(map[string]SensorSnapshot, len(agentIDs))
	for rows.Next() {
		var id string
		var r SensorSnapshot
		if err := rows.Scan(&id, &r.CollectedAt, &r.Version, &r.Data); err != nil {
			return nil, fmt.Errorf("scan sensor snapshot: %w", err)
		}
		out[id] = r
	}
	return out, rows.Err()
}

// SensorCoverageRow summarises one sensor across the whole fleet.
type SensorCoverageRow struct {
	Sensor string `json:"sensor"`
	// Agents is how many endpoints have ever reported this sensor.
	Agents int `json:"agents"`
	// Newest and Oldest bracket the freshness of what is cached. Oldest is
	// the interesting one: a sensor whose newest collection is seconds ago
	// can still be badly stale on half the fleet, and an average would hide
	// exactly that.
	Newest *time.Time `json:"newest,omitempty"`
	Oldest *time.Time `json:"oldest,omitempty"`
	// Stale counts endpoints whose last collection is older than the cutoff.
	Stale int `json:"stale"`
	// ByOS counts the endpoints reporting it per operating system (linux,
	// windows, darwin, and haos for Home Assistant OS), so a sensor broken
	// on one platform shows as a gap rather than hiding in a fleet total.
	ByOS map[string]int `json:"by_os,omitempty"`
}

// SensorCoverage reports, per sensor, how much of the fleet is actually
// reporting it and how fresh that is. A sensor can be perfectly documented
// and still be silently broken on one platform — this is what makes that
// visible instead of requiring someone to notice a number looks old. The
// endpoints in leaveOut are not counted.
func (s *Store) SensorCoverage(ctx context.Context, leaveOut ...string) ([]SensorCoverageRow, error) {
	const staleAfter = time.Hour
	const q = `
SELECT sensor,
       count(*)                                        AS agents,
       max(collected_at)                               AS newest,
       min(collected_at)                               AS oldest,
       count(*) FILTER (WHERE collected_at < now() - $1::interval) AS stale
FROM agent_sensor_data
WHERE NOT agent_id = ANY($2)
GROUP BY sensor
UNION ALL
-- The SBOM scan files its reports in its own tables and runs daily, so
-- it is stale after two days rather than an hour.
SELECT 'sbom', count(*), max(scanned_at), min(scanned_at),
       count(*) FILTER (WHERE scanned_at < now() - interval '48 hours')
FROM sbom_scans
WHERE NOT agent_id = ANY($2)
HAVING count(*) > 0
ORDER BY sensor`
	if leaveOut == nil {
		leaveOut = []string{} // NULL would leave out every endpoint
	}
	rows, err := s.pool.Query(ctx, q, staleAfter, leaveOut)
	if err != nil {
		return nil, fmt.Errorf("sensor coverage: %w", err)
	}
	defer rows.Close()

	var out []SensorCoverageRow
	for rows.Next() {
		var r SensorCoverageRow
		if err := rows.Scan(&r.Sensor, &r.Agents, &r.Newest, &r.Oldest, &r.Stale); err != nil {
			return nil, fmt.Errorf("scan sensor coverage: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	osRows, err := s.pool.Query(ctx, `SELECT d.sensor, CASE WHEN a.platform = 'haos' THEN 'haos' ELSE a.os END, count(*)
FROM agent_sensor_data d JOIN agents a ON a.agent_id = d.agent_id WHERE NOT a.agent_id = ANY($1) GROUP BY 1, 2`, leaveOut)
	if err != nil {
		return nil, fmt.Errorf("sensor coverage by os: %w", err)
	}
	defer osRows.Close()
	idx := map[string]int{}
	for i, r := range out {
		idx[r.Sensor] = i
	}
	for osRows.Next() {
		var sensor, os string
		var n int
		if err := osRows.Scan(&sensor, &os, &n); err != nil {
			return nil, fmt.Errorf("scan sensor coverage by os: %w", err)
		}
		if i, ok := idx[sensor]; ok {
			if out[i].ByOS == nil {
				out[i].ByOS = map[string]int{}
			}
			out[i].ByOS[os] = n
		}
	}
	return out, osRows.Err()
}

// AgentCountsByOS counts endpoints per operating system, Home Assistant OS
// apart, for coverage's "N of M" per platform.
func (s *Store) AgentCountsByOS(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT CASE WHEN platform = 'haos' THEN 'haos' ELSE os END, count(*) FROM agents GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var os string
		var n int
		if err := rows.Scan(&os, &n); err != nil {
			return nil, err
		}
		out[os] = n
	}
	return out, rows.Err()
}

// ListSensorTimes returns when each agent last published each sensor,
// which is what a client-health view needs and all it needs: the payloads
// stay on disk.
func (s *Store) ListSensorTimes(ctx context.Context) (map[string]map[string]time.Time, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, sensor, collected_at FROM agent_sensor_data`)
	if err != nil {
		return nil, fmt.Errorf("list sensor times: %w", err)
	}
	defer rows.Close()
	out := map[string]map[string]time.Time{}
	for rows.Next() {
		var agent, sensor string
		var at time.Time
		if err := rows.Scan(&agent, &sensor, &at); err != nil {
			return nil, fmt.Errorf("scan sensor time: %w", err)
		}
		if out[agent] == nil {
			out[agent] = map[string]time.Time{}
		}
		out[agent][sensor] = at
	}
	return out, rows.Err()
}
