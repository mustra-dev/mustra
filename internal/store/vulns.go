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
	for _, r := range rows {
		const q = `
INSERT INTO agent_vulnerabilities (agent_id, package_name, package_version, vuln_id, severity, suppressed, suppressed_reason, checked_at, source, ecosystem, fixed_version)
VALUES ($1, $2, left($3, 256), $4, $5, $6, $7, now(), $8, $9, $10)
ON CONFLICT (agent_id, package_name, vuln_id, package_version, ecosystem) DO NOTHING`
		if _, err := tx.Exec(ctx, q, agentID, r.PackageName, r.PackageVersion, r.VulnID, r.Severity, r.Suppressed, r.SuppressedReason, r.Source, r.Ecosystem, r.FixedVersion); err != nil {
			return fmt.Errorf("insert agent vulnerability: %w", err)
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

// ListAgentFindings is ListAllAgentVulnerabilities with one row for each
// package an endpoint has a vulnerability in, however many vulnerable
// versions of it are installed: what is counted, announced and reported.
func (s *Store) ListAgentFindings(ctx context.Context) ([]AgentVulnRow, error) {
	rows, err := s.ListAllAgentVulnerabilities(ctx)
	if err != nil {
		return nil, err
	}
	return mergeVersions(rows), nil
}

// mergeVersions joins the versions of one endpoint, package and
// vulnerability into one row. A version that is open decides over one the
// distribution ruled out, and only the open versions are then named.
func mergeVersions(rows []AgentVulnRow) []AgentVulnRow {
	type key struct{ agent, pkg, vuln string }
	at := make(map[key]int, len(rows))
	versions := map[int][]string{}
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
			}
			continue
		}
		if versions[i] == nil {
			versions[i] = []string{have.PackageVersion}
		}
		if !slices.Contains(versions[i], r.PackageVersion) {
			versions[i] = append(versions[i], r.PackageVersion)
		}
		if have.FixedVersion == "" {
			have.FixedVersion = r.FixedVersion
		}
		// Installed by the operating system decides over found by the SBOM.
		if r.Source == "" {
			have.Source, have.Ecosystem = "", r.Ecosystem
		}
	}
	for i, v := range versions {
		out[i].PackageVersion = strings.Join(v, ", ")
	}
	return out
}

// ListAllAgentVulnerabilities returns every current vulnerability match
// across the fleet, joined with agent and vuln-detail context: one row for
// each vulnerable version. Counts read ListAgentFindings instead.
func (s *Store) ListAllAgentVulnerabilities(ctx context.Context) ([]AgentVulnRow, error) {
	const q = `
SELECT v.agent_id, a.hostname, a.os, a.site, v.package_name, v.package_version, v.vuln_id, v.severity,
       coalesce(d.summary, ''), coalesce(d.cve_ids, '{}'), coalesce(nullif(v.fixed_version, ''), d.fixed_versions ->> v.package_name, ''),
       v.suppressed, v.suppressed_reason, v.checked_at, v.source, v.ecosystem
FROM agent_vulnerabilities v
JOIN agents a ON a.agent_id = v.agent_id
LEFT JOIN vuln_details_cache d ON d.vuln_id = v.vuln_id
ORDER BY a.hostname, v.severity, v.package_name, v.vuln_id, v.package_version`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list all agent vulnerabilities: %w", err)
	}
	defer rows.Close()
	var out []AgentVulnRow
	for rows.Next() {
		var r AgentVulnRow
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.OS, &r.Site, &r.PackageName, &r.PackageVersion,
			&r.VulnID, &r.Severity, &r.Summary, &r.CVEIDs, &r.FixedVersion,
			&r.Suppressed, &r.SuppressedReason, &r.CheckedAt, &r.Source, &r.Ecosystem); err != nil {
			return nil, fmt.Errorf("scan agent vuln row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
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
	VulnID        string
	Severity      string
	CVSSScore     *float64
	Summary       string
	CVEIDs        []string
	FixedVersions map[string]string // package name -> fixed version
	// UbuntuPriority is Ubuntu's priority for the advisory ("" when it has
	// none); nil for a detail cached before it was recorded.
	UbuntuPriority *string
	// Affected says which packages of which release an advisory is about, for
	// a distribution that numbers its own.
	Affected []VulnAffected
	// FetchedAt is when a cached detail was read from its source.
	FetchedAt time.Time
}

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
	out := map[string]VulnDetail{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT vuln_id, severity, cvss_score, summary, cve_ids, fixed_versions, ubuntu_priority, affected, fetched_at FROM vuln_details_cache WHERE vuln_id = ANY($1)`, ids)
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
