package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// AgentVulnerability is one (agent, package version, known vulnerability) match —
// see schema.sql's agent_vulnerabilities table.
type AgentVulnerability struct {
	AgentID        string
	PackageName    string
	PackageVersion string
	VulnID         string
	Severity       string
	// Suppressed marks a finding that the distribution's own security
	// team says needs no action here — already fixed by a backport, or
	// explicitly declined an advisory. Kept rather than dropped so the
	// record is complete and the judgement is auditable, but excluded from
	// counts and hidden by default.
	Suppressed       bool
	SuppressedReason string
	CheckedAt        time.Time
	// Source is "" for an installed OS package, "sbom" for a component
	// the SBOM scan found inside installed software; Ecosystem is then
	// the component's (npm, PyPI, Maven, ...).
	Source    string
	Ecosystem string
	// FixedVersion is the first version with the fix for this endpoint's own
	// release, when the scan knows it; else the advisory's is shown.
	FixedVersion string
}

// ReplaceAgentVulnerabilities overwrites the full vulnerability set for one
// agent — a fixed package's row just stops being written on the next scan,
// rather than needing an explicit "resolved" flag.
func (s *Store) ReplaceAgentVulnerabilities(ctx context.Context, agentID string, rows []AgentVulnerability) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin replace agent vulnerabilities: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM agent_vulnerabilities WHERE agent_id = $1`, agentID); err != nil {
		return fmt.Errorf("clear agent vulnerabilities: %w", err)
	}
	// Whole columns at a time: a kernel alone has about a thousand findings,
	// and a statement for each made a scan of a large fleet take most of its
	// time in round trips.
	for batch := range slices.Chunk(rows, 5000) {
		n := len(batch)
		names, versions, ids, severities := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		suppressed, reasons := make([]bool, n), make([]string, n)
		sources, ecosystems, fixed := make([]string, n), make([]string, n), make([]string, n)
		for i, r := range batch {
			names[i], versions[i], ids[i], severities[i] = r.PackageName, r.PackageVersion, r.VulnID, r.Severity
			suppressed[i], reasons[i] = r.Suppressed, r.SuppressedReason
			sources[i], ecosystems[i], fixed[i] = r.Source, r.Ecosystem, r.FixedVersion
		}
		const q = `
INSERT INTO agent_vulnerabilities (agent_id, package_name, package_version, vuln_id, severity, suppressed, suppressed_reason, checked_at, source, ecosystem, fixed_version)
SELECT $1, name, left(version, 256), vuln_id, severity, suppressed, reason, now(), source, ecosystem, fixed
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::bool[], $7::text[], $8::text[], $9::text[], $10::text[])
	WITH ORDINALITY AS f(name, version, vuln_id, severity, suppressed, reason, source, ecosystem, fixed, n)
ORDER BY n
ON CONFLICT (agent_id, package_name, vuln_id, package_version, ecosystem) DO NOTHING`
		if _, err := tx.Exec(ctx, q, agentID, names, versions, ids, severities, suppressed, reasons, sources, ecosystems, fixed); err != nil {
			return fmt.Errorf("insert agent vulnerabilities: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit replace agent vulnerabilities: %w", err)
	}
	return nil
}

// AgentVulnRow is one vulnerability match joined with enough inventory
// context to render the Risk page and the home dashboard's mini charts
// without a second round trip.
type AgentVulnRow struct {
	AgentID        string
	Hostname       string
	OS             string
	Site           string
	PackageName    string
	PackageVersion string
	VulnID         string
	Severity       string
	Summary        string
	CVEIDs         []string
	FixedVersion   string // this package's fixed version per the advisory, if OSV published one
	// Suppressed carries the distribution's own judgement: this finding
	// needs no action on this host. Excluded from counts, kept for audit.
	Suppressed       bool
	SuppressedReason string
	CheckedAt        time.Time
	// Source and Ecosystem: see AgentVulnerability.
	Source    string
	Ecosystem string
}

// FindingFilter narrows ListAgentFindings; the zero value asks for all.
type FindingFilter struct {
	AgentID string
	VulnID  string
}

// ListAgentFindings is what counts, announcements and reports are made of:
// one row for each package an endpoint has a vulnerability in, however many
// vulnerable versions of it are installed. A finding the distribution ruled
// out for every one of them is left out; those are the larger part (a Debian
// or Ubuntu kernel has about a thousand) and CountSuppressedFindings counts
// them where the database is.
func (s *Store) ListAgentFindings(ctx context.Context, filter FindingFilter) ([]AgentVulnRow, error) {
	rows, err := s.listAgentVulnerabilities(ctx, `NOT v.suppressed AND ($1 = '' OR v.agent_id = $1) AND ($2 = '' OR v.vuln_id = $2)`,
		filter.AgentID, filter.VulnID)
	if err != nil {
		return nil, err
	}
	return mergeVersions(rows), nil
}

// CountSuppressedFindings is how many findings ListAgentFindings leaves out,
// under the same filter; for the whole fleet, without the endpoints that
// left it (GoneAgents).
func (s *Store) CountSuppressedFindings(ctx context.Context, filter FindingFilter) (int, error) {
	var n int
	// Endpoint by endpoint: grouping the whole table sorts millions of rows.
	err := s.pool.QueryRow(ctx, `
SELECT coalesce(sum(n), 0) FROM agents a, LATERAL (
  SELECT count(*) AS n FROM (
    SELECT 1 FROM agent_vulnerabilities v WHERE v.agent_id = a.agent_id AND ($2 = '' OR v.vuln_id = $2)
    GROUP BY v.package_name, v.vuln_id HAVING bool_and(v.suppressed)
  ) ruled_out
) per_endpoint WHERE a.agent_id = $1 OR $1 = '' AND NOT `+goneAgent(3), filter.AgentID, filter.VulnID, presenceKeptOffline).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count suppressed findings: %w", err)
	}
	return n, nil
}

// VulnCounts is how many findings an endpoint has, and how many of them
// are critical or high.
type VulnCounts struct{ All, Severe int }

// CountVulnsByAgent counts ListAgentFindings for each endpoint.
func (s *Store) CountVulnsByAgent(ctx context.Context) (map[string]VulnCounts, error) {
	rows, err := s.pool.Query(ctx, `
SELECT agent_id, count(*), count(*) FILTER (WHERE severe) FROM (
  SELECT agent_id, bool_or(severity IN ('critical', 'high')) AS severe
  FROM agent_vulnerabilities WHERE NOT suppressed
  GROUP BY agent_id, package_name, vuln_id
) findings GROUP BY agent_id`)
	if err != nil {
		return nil, fmt.Errorf("count findings: %w", err)
	}
	defer rows.Close()
	out := map[string]VulnCounts{}
	for rows.Next() {
		var id string
		var c VulnCounts
		if err := rows.Scan(&id, &c.All, &c.Severe); err != nil {
			return nil, fmt.Errorf("scan finding counts: %w", err)
		}
		out[id] = c
	}
	return out, rows.Err()
}

// mergeVersions joins the versions of one endpoint, package and
// vulnerability into one row. A version that is open decides over one the
// distribution ruled out, and only the open versions are then named.
func mergeVersions(rows []AgentVulnRow) []AgentVulnRow {
	type key struct{ agent, pkg, vuln string }
	at := make(map[key]int, len(rows))
	versions, fixes := map[int][]string{}, map[int][]string{}
	out := make([]AgentVulnRow, 0, len(rows))
	for _, r := range rows {
		k := key{r.AgentID, r.PackageName, r.VulnID}
		i, ok := at[k]
		if !ok {
			at[k] = len(out)
			out = append(out, r)
			continue
		}
		have := &out[i]
		if r.Suppressed != have.Suppressed {
			if have.Suppressed {
				*have = r
				delete(versions, i)
				delete(fixes, i)
			}
			continue
		}
		if versions[i] == nil {
			versions[i] = []string{have.PackageVersion}
		}
		if !slices.Contains(versions[i], r.PackageVersion) {
			versions[i] = append(versions[i], r.PackageVersion)
		}
		// Two major versions of a library have a fix each.
		if have.FixedVersion == "" {
			have.FixedVersion = r.FixedVersion
		} else if r.FixedVersion != "" {
			if fixes[i] == nil {
				fixes[i] = []string{have.FixedVersion}
			}
			if !slices.Contains(fixes[i], r.FixedVersion) {
				fixes[i] = append(fixes[i], r.FixedVersion)
			}
		}
		// Installed by the operating system decides over found by the SBOM.
		if r.Source == "" {
			have.Source, have.Ecosystem = "", r.Ecosystem
		}
	}
	for i, v := range versions {
		out[i].PackageVersion = strings.Join(v, ", ")
	}
	for i, v := range fixes {
		out[i].FixedVersion = strings.Join(v, ", ")
	}
	return out
}

// ListSetAsideByDistribution is the findings on the endpoints' own packages
// that need nothing doing, with why; the other fields are left empty.
func (s *Store) ListSetAsideByDistribution(ctx context.Context) ([]AgentVulnerability, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, package_name, package_version, vuln_id, suppressed_reason
FROM agent_vulnerabilities WHERE suppressed AND source = ''`)
	if err != nil {
		return nil, fmt.Errorf("list findings set aside: %w", err)
	}
	defer rows.Close()
	var out []AgentVulnerability
	for rows.Next() {
		r := AgentVulnerability{Suppressed: true}
		if err := rows.Scan(&r.AgentID, &r.PackageName, &r.PackageVersion, &r.VulnID, &r.SuppressedReason); err != nil {
			return nil, fmt.Errorf("scan finding set aside: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllAgentVulnerabilities returns every current vulnerability match
// across the fleet, joined with agent and vuln-detail context: one row for
// each vulnerable version. Counts read ListAgentFindings instead.
func (s *Store) ListAllAgentVulnerabilities(ctx context.Context) ([]AgentVulnRow, error) {
	return s.listAgentVulnerabilities(ctx, `true`)
}

// ListSBOMFindings returns the open findings on what the SBOM scan found
// inside installed software, one row for each vulnerable version.
func (s *Store) ListSBOMFindings(ctx context.Context) ([]AgentVulnRow, error) {
	return s.listAgentVulnerabilities(ctx, `v.source = 'sbom' AND NOT v.suppressed`)
}

// listAgentVulnerabilities reads the matches that where, over the columns of
// agent_vulnerabilities v, lets through.
//
// What is known about a vulnerability is read once and shared by its rows: the
// same few thousand are found on every endpoint, and a copy of the text for
// each took most of the time and memory.
func (s *Store) listAgentVulnerabilities(ctx context.Context, where string, args ...any) ([]AgentVulnRow, error) {
	rows, err := s.pool.Query(ctx, `
SELECT v.agent_id, a.hostname, a.os, a.site, v.package_name, v.package_version, v.vuln_id, v.severity,
       v.fixed_version, v.suppressed, v.suppressed_reason, v.checked_at, v.source, v.ecosystem
FROM agent_vulnerabilities v
JOIN agents a ON a.agent_id = v.agent_id
WHERE `+where+`
ORDER BY a.hostname, v.agent_id, v.severity, v.package_name, v.vuln_id, v.package_version`, args...)
	if err != nil {
		return nil, fmt.Errorf("list all agent vulnerabilities: %w", err)
	}
	defer rows.Close()
	same := map[string]string{}
	share := func(fields ...*string) {
		for _, f := range fields {
			if have, ok := same[*f]; ok {
				*f = have
			} else {
				same[*f] = *f
			}
		}
	}
	var out []AgentVulnRow
	seen := map[string]bool{}
	var ids []string
	for rows.Next() {
		var r AgentVulnRow
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.OS, &r.Site, &r.PackageName, &r.PackageVersion,
			&r.VulnID, &r.Severity, &r.FixedVersion,
			&r.Suppressed, &r.SuppressedReason, &r.CheckedAt, &r.Source, &r.Ecosystem); err != nil {
			return nil, fmt.Errorf("scan agent vuln row: %w", err)
		}
		share(&r.AgentID, &r.Hostname, &r.OS, &r.Site, &r.PackageName, &r.PackageVersion,
			&r.VulnID, &r.Severity, &r.FixedVersion, &r.SuppressedReason, &r.Source, &r.Ecosystem)
		if !seen[r.VulnID] {
			seen[r.VulnID] = true
			ids = append(ids, r.VulnID)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list all agent vulnerabilities: %w", err)
	}
	// Without the releases each is about, which are most of its size.
	details, err := s.cachedVulnDetails(ctx, ids, oldFixes+`, d.ubuntu_priority, '[]'::jsonb`)
	if err != nil {
		return nil, err
	}
	for i := range out {
		r := &out[i]
		d := details[r.VulnID]
		r.Summary, r.CVEIDs = d.Summary, d.CVEIDs
		if r.CVEIDs == nil {
			r.CVEIDs = []string{}
		}
		if r.FixedVersion == "" {
			r.FixedVersion = d.FixedVersions[r.PackageName]
		}
	}
	return out, nil
}

// ListAgentIDsAffectedByVuln returns every agent currently carrying a given
// vuln_id, for a patch deploy or schedule that targets a CVE rather than an
// OS, site or device. A finding the distribution ruled out is not one: the
// Risk page does not show that endpoint as affected either.
func (s *Store) ListAgentIDsAffectedByVuln(ctx context.Context, vulnID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT agent_id FROM agent_vulnerabilities WHERE vuln_id = $1 AND NOT suppressed`, vulnID)
	if err != nil {
		return nil, fmt.Errorf("list agents affected by vuln: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan affected agent id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// VulnDetail is OSV's full record for one vulnerability ID, cached locally
// so re-scanning doesn't refetch details for a vuln already looked up.
type VulnDetail struct {
	VulnID    string
	Severity  string
	CVSSScore *float64
	Summary   string
	CVEIDs    []string
	// FixedVersions is what earlier servers cached in place of Affected: one
	// version for each package name, of whichever release came first.
	FixedVersions map[string]string
	// UbuntuPriority is Ubuntu's priority for the advisory ("" when it has
	// none); nil for a detail cached before it was recorded.
	UbuntuPriority *string
	// Affected says which packages of which release an advisory is about.
	Affected []VulnAffected
	// FetchedAt is when a cached detail was read from its source.
	FetchedAt time.Time
}

// OldFixes reports a detail that an earlier server cached. It does not say
// which release its fixed versions are for, so it has to be fetched again.
func (d VulnDetail) OldFixes() bool { return len(d.FixedVersions) > 0 && len(d.Affected) == 0 }

// oldFixes is the fixed_versions of such a detail d, else empty.
const oldFixes = `CASE WHEN d.fixed_versions = '{}' THEN d.fixed_versions WHEN d.affected = '[]' THEN d.fixed_versions ELSE '{}' END`

// VulnAffected is one package an advisory is about, as osv.Affected.
type VulnAffected struct {
	Ecosystem string   `json:"e"`
	Name      string   `json:"n"`
	Fixed     string   `json:"f,omitempty"`
	Modules   []string `json:"m,omitempty"`
}

// GetCachedVulnDetails returns whichever of the given IDs are already
// cached — callers fetch the rest from OSV and store them with
// UpsertVulnDetails.
func (s *Store) GetCachedVulnDetails(ctx context.Context, ids []string) (map[string]VulnDetail, error) {
	return s.cachedVulnDetails(ctx, ids, `d.fixed_versions, d.ubuntu_priority, d.affected`)
}

func (s *Store) cachedVulnDetails(ctx context.Context, ids []string, fixes string) (map[string]VulnDetail, error) {
	out := map[string]VulnDetail{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT d.vuln_id, d.severity, d.cvss_score, d.summary, d.cve_ids, `+fixes+`, d.fetched_at FROM vuln_details_cache d WHERE d.vuln_id = ANY($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("get cached vuln details: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var d VulnDetail
		var fixedRaw []byte
		if err := rows.Scan(&d.VulnID, &d.Severity, &d.CVSSScore, &d.Summary, &d.CVEIDs, &fixedRaw, &d.UbuntuPriority, &d.Affected, &d.FetchedAt); err != nil {
			return nil, fmt.Errorf("scan vuln detail: %w", err)
		}
		if len(fixedRaw) > 0 {
			_ = json.Unmarshal(fixedRaw, &d.FixedVersions)
		}
		out[d.VulnID] = d
	}
	return out, rows.Err()
}

// UpsertVulnDetails stores freshly-fetched OSV vulnerability details.
func (s *Store) UpsertVulnDetails(ctx context.Context, details []VulnDetail) error {
	if len(details) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin upsert vuln details: %w", err)
	}
	defer tx.Rollback(ctx)
	const q = `
INSERT INTO vuln_details_cache (vuln_id, severity, cvss_score, summary, cve_ids, fixed_versions, ubuntu_priority, affected, fetched_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (vuln_id) DO UPDATE SET severity = EXCLUDED.severity, cvss_score = EXCLUDED.cvss_score,
    summary = EXCLUDED.summary, cve_ids = EXCLUDED.cve_ids, fixed_versions = EXCLUDED.fixed_versions,
    ubuntu_priority = EXCLUDED.ubuntu_priority, affected = EXCLUDED.affected, fetched_at = now()`
	for _, d := range details {
		fixed := d.FixedVersions
		if fixed == nil {
			fixed = map[string]string{}
		}
		// A nil slice reaches Postgres as NULL, not as an empty array, and
		// the column is NOT NULL. Plenty of OSV records carry no CVE alias
		// (a GHSA that never got one), and because this is a single
		// transaction, one such record used to discard the entire batch.
		cves := d.CVEIDs
		if cves == nil {
			cves = []string{}
		}
		fixedRaw, err := json.Marshal(fixed)
		if err != nil {
			return fmt.Errorf("marshal fixed versions for %s: %w", d.VulnID, err)
		}
		if d.Affected == nil {
			d.Affected = []VulnAffected{}
		}
		affected, err := json.Marshal(d.Affected)
		if err != nil {
			return fmt.Errorf("marshal affected packages for %s: %w", d.VulnID, err)
		}
		if _, err := tx.Exec(ctx, q, d.VulnID, d.Severity, d.CVSSScore, d.Summary, cves, fixedRaw, d.UbuntuPriority, affected); err != nil {
			return fmt.Errorf("upsert vuln detail: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// VulnScanState tracks when the fleet-wide vulnerability scan last ran, for
// the Risk page's "last checked" display and to avoid overlapping runs.
func (s *Store) SetLastVulnScan(ctx context.Context, at time.Time) error {
	return s.SetSetting(ctx, "vuln.last_scan_at", at.UTC().Format(time.RFC3339), "vuln-scanner")
}

func (s *Store) GetLastVulnScan(ctx context.Context) (*time.Time, error) {
	all, err := s.GetAllSettings(ctx)
	if err != nil {
		return nil, err
	}
	v, ok := all["vuln.last_scan_at"]
	if !ok || v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil, nil
	}
	return &t, nil
}
