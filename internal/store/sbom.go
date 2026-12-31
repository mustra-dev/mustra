package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// SBOMComponentRow is one component found in one place on one endpoint.
type SBOMComponentRow struct {
	AgentID     string
	ComponentID int64
	Ecosystem   string
	Name        string
	Version     string
	PURL        string
	License     string
	Path        string
	Owner       string
	Kind        string
	Managed     string
}

// SBOMScan is the last scan an endpoint reported.
type SBOMScan struct {
	AgentID         string
	ScannedAt       time.Time
	ReceivedAt      time.Time
	DurationMS      int64
	FilesExamined   int
	Components      int
	Truncated       bool
	TruncatedReason string
	Errors          []string
	Roots           []string
	Trigger         string
	// StreamAt is when the report entered the agent stream; an older report
	// than the stored one is ignored. Zero when unknown.
	StreamAt time.Time
	// Images are the endpoint's container images; nil when the report did not
	// say, and what is stored then stays for a while.
	Images []ContainerImage
	// ImagesRead is whether any report so far did.
	ImagesRead bool
}

// ReplaceAgentSBOM replaces one endpoint's components with a new scan's,
// in one transaction: identities are added to the shared table once, and
// the endpoint's rows are rewritten to point at them.
func (s *Store) ReplaceAgentSBOM(ctx context.Context, scan SBOMScan, rows []SBOMComponentRow) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin replace sbom: %w", err)
	}
	defer tx.Rollback(ctx)
	// Shared with every other report, exclusive with the prune: a prune
	// deciding an identity is unused must not run while a report is
	// between upserting that identity and linking to it.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtext($1))`, sbomIdentityLock); err != nil {
		return fmt.Errorf("sbom identity lock: %w", err)
	}

	if !scan.StreamAt.IsZero() {
		var superseded bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sbom_scans WHERE agent_id = $1 AND `+
			fmt.Sprintf(streamNewer, "stream_at", "$2::timestamptz")+`)`, scan.AgentID, scan.StreamAt).Scan(&superseded); err != nil {
			return fmt.Errorf("sbom superseded: %w", err)
		}
		if superseded {
			return nil // a late redelivery; the newer scan stands
		}
	}

	n := len(rows)
	eco, name, ver, purl, lic := make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	path, owner, kind, managed := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	for i, r := range rows {
		eco[i], name[i], ver[i], purl[i], lic[i] = r.Ecosystem, r.Name, r.Version, r.PURL, r.License
		path[i], owner[i], kind[i], managed[i] = r.Path, r.Owner, r.Kind, r.Managed
	}
	// Identities first. A purl or license learned later fills in an empty
	// one; it never overwrites what another endpoint reported.
	if _, err := tx.Exec(ctx, `
INSERT INTO sbom_components (ecosystem, name, version, purl, license)
SELECT DISTINCT ON (e, n, v) e, n, v, p, l FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) AS t(e, n, v, p, l)
ORDER BY e, n, v, p DESC, l DESC
ON CONFLICT (ecosystem, name, version) DO UPDATE
  SET purl = CASE WHEN sbom_components.purl = '' THEN EXCLUDED.purl ELSE sbom_components.purl END,
      license = CASE WHEN sbom_components.license = '' THEN EXCLUDED.license ELSE sbom_components.license END
  WHERE (sbom_components.purl = '' AND EXCLUDED.purl <> '') OR (sbom_components.license = '' AND EXCLUDED.license <> '')`,
		eco, name, ver, purl, lic); err != nil {
		return fmt.Errorf("upsert sbom components: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM agent_sbom_components WHERE agent_id = $1`, scan.AgentID); err != nil {
		return fmt.Errorf("clear agent sbom: %w", err)
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO agent_sbom_components (agent_id, component_id, path, owner, kind, managed)
SELECT $1, c.id, t.path, t.owner, t.kind, t.managed
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[]) AS t(e, n, v, path, owner, kind, managed)
JOIN sbom_components c ON c.ecosystem = t.e AND c.name = t.n AND c.version = t.v
ON CONFLICT DO NOTHING`, scan.AgentID, eco, name, ver, path, owner, kind, managed); err != nil {
		return fmt.Errorf("insert agent sbom: %w", err)
	}
	if err := replaceContainerImages(ctx, tx, scan.AgentID, scan.Images); err != nil {
		return err
	}
	var streamAt *time.Time
	if !scan.StreamAt.IsZero() {
		streamAt = &scan.StreamAt
	}
	errs, _ := json.Marshal(nonNilStrings(scan.Errors))
	roots, _ := json.Marshal(nonNilStrings(scan.Roots))
	if _, err := tx.Exec(ctx, `
INSERT INTO sbom_scans (agent_id, scanned_at, received_at, duration_ms, files_examined, components, truncated, truncated_reason, errors, roots, trigger, stream_at, images_read)
VALUES ($1, $2, now(), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (agent_id) DO UPDATE SET scanned_at = EXCLUDED.scanned_at, received_at = now(), duration_ms = EXCLUDED.duration_ms,
  files_examined = EXCLUDED.files_examined, components = EXCLUDED.components, truncated = EXCLUDED.truncated,
  truncated_reason = EXCLUDED.truncated_reason, errors = EXCLUDED.errors, roots = EXCLUDED.roots, trigger = EXCLUDED.trigger, stream_at = EXCLUDED.stream_at,
  images_read = sbom_scans.images_read OR EXCLUDED.images_read`,
		scan.AgentID, scan.ScannedAt, scan.DurationMS, scan.FilesExamined, len(rows), scan.Truncated, scan.TruncatedReason,
		errs, roots, scan.Trigger, streamAt, scan.Images != nil); err != nil {
		return fmt.Errorf("record sbom scan: %w", err)
	}
	return tx.Commit(ctx)
}

const sbomRowColumns = `a.agent_id, c.id, c.ecosystem, c.name, c.version, c.purl, c.license, a.path, a.owner, a.kind, a.managed`

func scanSBOMRows(rows pgx.Rows) ([]SBOMComponentRow, error) {
	defer rows.Close()
	var out []SBOMComponentRow
	for rows.Next() {
		var r SBOMComponentRow
		if err := rows.Scan(&r.AgentID, &r.ComponentID, &r.Ecosystem, &r.Name, &r.Version, &r.PURL, &r.License,
			&r.Path, &r.Owner, &r.Kind, &r.Managed); err != nil {
			return nil, fmt.Errorf("scan sbom row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAgentSBOM returns one endpoint's components, ordered for display.
func (s *Store) ListAgentSBOM(ctx context.Context, agentID string) ([]SBOMComponentRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sbomRowColumns+`
FROM agent_sbom_components a JOIN sbom_components c ON c.id = a.component_id
WHERE a.agent_id = $1 ORDER BY c.ecosystem, lower(c.name), c.version, a.path`, agentID)
	if err != nil {
		return nil, fmt.Errorf("list agent sbom: %w", err)
	}
	return scanSBOMRows(rows)
}

// ListSBOMForAgents returns the components of the given endpoints, or of
// every endpoint when agentIDs is nil (an export of the fleet).
func (s *Store) ListSBOMForAgents(ctx context.Context, agentIDs []string) ([]SBOMComponentRow, error) {
	q := `SELECT ` + sbomRowColumns + `
FROM agent_sbom_components a JOIN sbom_components c ON c.id = a.component_id`
	args := []any{}
	if agentIDs != nil {
		q += ` WHERE a.agent_id = ANY($1)`
		args = append(args, agentIDs)
	}
	q += ` ORDER BY a.agent_id, c.ecosystem, lower(c.name), c.version, a.path`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list sbom for agents: %w", err)
	}
	return scanSBOMRows(rows)
}

// SBOMByAgent returns the fleet's component identities by ID, and which of
// them each scanned endpoint has. An endpoint that was never scanned is
// missing; one whose scan found nothing has an empty list.
func (s *Store) SBOMByAgent(ctx context.Context) (map[int64]SBOMComponentRow, map[string][]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT s.agent_id, COALESCE(array_agg(DISTINCT a.component_id) FILTER (WHERE a.component_id IS NOT NULL), '{}')
FROM sbom_scans s LEFT JOIN agent_sbom_components a ON a.agent_id = s.agent_id GROUP BY s.agent_id`)
	if err != nil {
		return nil, nil, fmt.Errorf("sbom by agent: %w", err)
	}
	defer rows.Close()
	byAgent := map[string][]int64{}
	for rows.Next() {
		var id string
		var ids []int64
		if err := rows.Scan(&id, &ids); err != nil {
			return nil, nil, fmt.Errorf("scan sbom by agent: %w", err)
		}
		byAgent[id] = ids
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	comps, err := s.pool.Query(ctx, `SELECT id, ecosystem, name, version, license FROM sbom_components`)
	if err != nil {
		return nil, nil, fmt.Errorf("list sbom components: %w", err)
	}
	defer comps.Close()
	components := map[int64]SBOMComponentRow{}
	for comps.Next() {
		var c SBOMComponentRow
		if err := comps.Scan(&c.ComponentID, &c.Ecosystem, &c.Name, &c.Version, &c.License); err != nil {
			return nil, nil, fmt.Errorf("scan sbom component: %w", err)
		}
		components[c.ComponentID] = c
	}
	return components, byAgent, comps.Err()
}

// ListSBOMForVulnScan returns the components the vulnerability scan looks
// up: everything not installed by the operating system.
func (s *Store) ListSBOMForVulnScan(ctx context.Context) ([]SBOMComponentRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sbomRowColumns+`
FROM agent_sbom_components a JOIN sbom_components c ON c.id = a.component_id
WHERE a.managed = ''`)
	if err != nil {
		return nil, fmt.Errorf("list sbom for vuln scan: %w", err)
	}
	return scanSBOMRows(rows)
}

// SBOMSearch narrows the fleet's components. Name matches any part of the
// component's name or purl, case ignored; Ecosystem matches exactly.
type SBOMSearch struct {
	Name      string
	Ecosystem string
	// AgentIDs, when not nil, counts only these endpoints (a group).
	AgentIDs []string
	// OnlyVulnerable keeps identities with an open vulnerability finding.
	OnlyVulnerable bool
	// VulnerableFirst puts those before the others.
	VulnerableFirst bool
	// Version, when not nil, says whether a version is wanted. It is asked
	// before Limit counts, so a narrow search is never cut short.
	Version func(string) bool
	// Limit bounds the identities returned.
	Limit int
}

// SBOMComponentSummary is one component identity with how widely it is
// installed.
type SBOMComponentSummary struct {
	ID        int64
	Ecosystem string
	Name      string
	Version   string
	PURL      string
	License   string
	Endpoints int
	Places    int
	// Vulns is how many distinct open vulnerabilities the scan matched to
	// this version, on any endpoint.
	Vulns int
}

// SearchSBOMComponents returns component identities matching the search,
// with how many endpoints carry each.
func (s *Store) SearchSBOMComponents(ctx context.Context, f SBOMSearch) ([]SBOMComponentSummary, error) {
	if f.Limit <= 0 {
		f.Limit = 5000
	}
	var where []string
	args := []any{}
	if n := strings.TrimSpace(f.Name); n != "" {
		args = append(args, "%"+escapeLike(strings.ToLower(n))+"%")
		where = append(where, fmt.Sprintf("(lower(c.name) LIKE $%d OR lower(c.purl) LIKE $%d)", len(args), len(args)))
	}
	if f.Ecosystem != "" {
		args = append(args, f.Ecosystem)
		where = append(where, fmt.Sprintf("c.ecosystem = $%d", len(args)))
	}
	if f.AgentIDs != nil {
		args = append(args, f.AgentIDs)
		where = append(where, fmt.Sprintf("a.agent_id = ANY($%d)", len(args)))
	}
	q := `SELECT c.id, c.ecosystem, c.name, c.version, c.purl, c.license, count(DISTINCT a.agent_id), count(*), coalesce(v.n, 0)
FROM sbom_components c JOIN agent_sbom_components a ON a.component_id = c.id
LEFT JOIN (SELECT ecosystem, package_name, package_version, count(DISTINCT vuln_id) AS n
  FROM agent_vulnerabilities WHERE source = 'sbom' AND NOT suppressed GROUP BY 1, 2, 3) v
  ON v.ecosystem = c.ecosystem AND v.package_name = c.name AND v.package_version = c.version`
	if f.OnlyVulnerable {
		where = append(where, "v.n > 0")
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` GROUP BY c.id, v.n ORDER BY `
	if f.VulnerableFirst {
		q += `(v.n IS NOT NULL) DESC, `
	}
	q += `count(DISTINCT a.agent_id) DESC, lower(c.name), c.version`
	if f.Version == nil {
		args = append(args, f.Limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(args))
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("search sbom components: %w", err)
	}
	defer rows.Close()
	var out []SBOMComponentSummary
	for len(out) < f.Limit && rows.Next() {
		var c SBOMComponentSummary
		if err := rows.Scan(&c.ID, &c.Ecosystem, &c.Name, &c.Version, &c.PURL, &c.License, &c.Endpoints, &c.Places, &c.Vulns); err != nil {
			return nil, fmt.Errorf("scan sbom component: %w", err)
		}
		if f.Version != nil && !f.Version(c.Version) {
			continue
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// ListSBOMPlaces returns where the given component identities are
// installed: across the fleet, or on agentIDs when not nil.
func (s *Store) ListSBOMPlaces(ctx context.Context, componentIDs []int64, agentIDs []string, limit int) ([]SBOMComponentRow, error) {
	q := `SELECT ` + sbomRowColumns + `
FROM agent_sbom_components a JOIN sbom_components c ON c.id = a.component_id
WHERE a.component_id = ANY($1)`
	args := []any{componentIDs, limit}
	if agentIDs != nil {
		q += ` AND a.agent_id = ANY($3)`
		args = append(args, agentIDs)
	}
	rows, err := s.pool.Query(ctx, q+` ORDER BY a.agent_id, lower(c.name), c.version, a.path LIMIT $2`, args...)
	if err != nil {
		return nil, fmt.Errorf("list sbom places: %w", err)
	}
	return scanSBOMRows(rows)
}

// GetSBOMScan returns an endpoint's last scan, or nil when it has never
// reported one.
func (s *Store) GetSBOMScan(ctx context.Context, agentID string) (*SBOMScan, error) {
	scans, err := s.listSBOMScans(ctx, agentID)
	if err != nil || len(scans) == 0 {
		return nil, err
	}
	return &scans[0], nil
}

// ListSBOMScans returns every endpoint's last scan.
func (s *Store) ListSBOMScans(ctx context.Context) ([]SBOMScan, error) {
	return s.listSBOMScans(ctx, "")
}

func (s *Store) listSBOMScans(ctx context.Context, agentID string) ([]SBOMScan, error) {
	q := `SELECT agent_id, scanned_at, received_at, duration_ms, files_examined, components, truncated, truncated_reason, errors, roots, trigger, images_read FROM sbom_scans`
	args := []any{}
	if agentID != "" {
		q += ` WHERE agent_id = $1`
		args = append(args, agentID)
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list sbom scans: %w", err)
	}
	defer rows.Close()
	var out []SBOMScan
	for rows.Next() {
		var sc SBOMScan
		var errs, roots []byte
		if err := rows.Scan(&sc.AgentID, &sc.ScannedAt, &sc.ReceivedAt, &sc.DurationMS, &sc.FilesExamined, &sc.Components,
			&sc.Truncated, &sc.TruncatedReason, &errs, &roots, &sc.Trigger, &sc.ImagesRead); err != nil {
			return nil, fmt.Errorf("scan sbom scan: %w", err)
		}
		_ = json.Unmarshal(errs, &sc.Errors)
		_ = json.Unmarshal(roots, &sc.Roots)
		out = append(out, sc)
	}
	return out, rows.Err()
}

// SBOMVulnCounts returns, per endpoint and component name and version, how
// many SBOM-sourced vulnerability findings it has (unsuppressed), keyed
// "agent\x00ecosystem\x00name\x00version"; agentID "" means the whole
// fleet.
func (s *Store) SBOMVulnCounts(ctx context.Context, agentID string) (map[string]int, error) {
	q := `SELECT agent_id, ecosystem, package_name, package_version, count(*) FROM agent_vulnerabilities WHERE source = 'sbom' AND NOT suppressed`
	args := []any{}
	if agentID != "" {
		q += ` AND agent_id = $1`
		args = append(args, agentID)
	}
	q += ` GROUP BY agent_id, ecosystem, package_name, package_version`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sbom vuln counts: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var a, e, n, v string
		var c int
		if err := rows.Scan(&a, &e, &n, &v, &c); err != nil {
			return nil, err
		}
		out[a+"\x00"+e+"\x00"+n+"\x00"+v] = c
	}
	return out, rows.Err()
}

// sbomIdentityLock names the advisory lock that keeps PruneSBOMComponents
// apart from ReplaceAgentSBOM.
const sbomIdentityLock = "sbom_components identities"

// PruneSBOMComponents removes identities no endpoint carries any longer, and
// the contents of images none runs.
// It holds the identity lock exclusively, so it waits for reports in
// flight and they wait for it: without that, a report that upserted an
// existing identity could have it deleted (and its fresh link with it, by
// cascade) before its own insert committed, since the DELETE's NOT EXISTS
// reads a snapshot that cannot see that insert.
func (s *Store) PruneSBOMComponents(ctx context.Context) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin prune sbom: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, sbomIdentityLock); err != nil {
		return 0, fmt.Errorf("sbom identity lock: %w", err)
	}
	tag, err := tx.Exec(ctx, `DELETE FROM sbom_components c WHERE NOT EXISTS (SELECT 1 FROM agent_sbom_components a WHERE a.component_id = c.id)`)
	if err != nil {
		return 0, fmt.Errorf("prune sbom components: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM container_image_contents c WHERE NOT EXISTS (SELECT 1 FROM container_images i WHERE i.content_id = c.id)`); err != nil {
		return 0, fmt.Errorf("prune container image contents: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit prune sbom: %w", err)
	}
	return tag.RowsAffected(), nil
}

// SBOMVulnerableComponents counts, per component identity
// ("ecosystem\x00name\x00version"), the distinct open vulnerabilities the
// scan matched to it on any endpoint.
func (s *Store) SBOMVulnerableComponents(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT ecosystem, package_name, package_version, count(DISTINCT vuln_id)
FROM agent_vulnerabilities WHERE source = 'sbom' AND NOT suppressed GROUP BY 1, 2, 3`)
	if err != nil {
		return nil, fmt.Errorf("sbom vulnerable components: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var e, n, v string
		var c int
		if err := rows.Scan(&e, &n, &v, &c); err != nil {
			return nil, err
		}
		out[e+"\x00"+n+"\x00"+v] = c
	}
	return out, rows.Err()
}

// SBOMEcosystemCount is one ecosystem's share of the fleet's components.
type SBOMEcosystemCount struct {
	Ecosystem  string
	Identities int
	Places     int
	Endpoints  int
}

// SBOMEcosystemCounts summarizes the components of the given endpoints,
// or of every endpoint when agentIDs is nil.
func (s *Store) SBOMEcosystemCounts(ctx context.Context, agentIDs []string) ([]SBOMEcosystemCount, error) {
	q := `SELECT c.ecosystem, count(DISTINCT c.id), count(*), count(DISTINCT a.agent_id)
FROM agent_sbom_components a JOIN sbom_components c ON c.id = a.component_id`
	args := []any{}
	if agentIDs != nil {
		q += ` WHERE a.agent_id = ANY($1)`
		args = append(args, agentIDs)
	}
	q += ` GROUP BY c.ecosystem ORDER BY c.ecosystem`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sbom ecosystem counts: %w", err)
	}
	defer rows.Close()
	var out []SBOMEcosystemCount
	for rows.Next() {
		var c SBOMEcosystemCount
		if err := rows.Scan(&c.Ecosystem, &c.Identities, &c.Places, &c.Endpoints); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountSBOMPlaces counts the component rows of the given endpoints (nil:
// every endpoint), so an export can refuse one too large to build.
func (s *Store) CountSBOMPlaces(ctx context.Context, agentIDs []string) (int, error) {
	q := `SELECT count(*) FROM agent_sbom_components`
	args := []any{}
	if agentIDs != nil {
		q += ` WHERE agent_id = ANY($1)`
		args = append(args, agentIDs)
	}
	var n int
	err := s.pool.QueryRow(ctx, q, args...).Scan(&n)
	return n, err
}

// VulnerableComponentPlace is where one endpoint carries a component version
// with an open finding.
type VulnerableComponentPlace struct {
	AgentID, Hostname, OS, Version, Path, Owner string
	// FixedVersions are those of its open findings; the highest fixes all.
	FixedVersions []string
}

// VulnerableComponentPlaces lists them for a component name, by endpoint.
// Copies the operating system manages are left out, as in the scan.
func (s *Store) VulnerableComponentPlaces(ctx context.Context, name string, limit int) ([]VulnerableComponentPlace, error) {
	rows, err := s.pool.Query(ctx, `
SELECT ag.agent_id, ag.hostname, ag.os, c.version, a.path, a.owner, 
       coalesce(array_agg(DISTINCT fix.version) FILTER (WHERE fix.version <> ''), '{}')
FROM agent_vulnerabilities v
JOIN agents ag ON ag.agent_id = v.agent_id
JOIN sbom_components c ON c.ecosystem = v.ecosystem AND c.name = v.package_name AND c.version = v.package_version
JOIN agent_sbom_components a ON a.component_id = c.id AND a.agent_id = v.agent_id
LEFT JOIN vuln_details_cache d ON d.vuln_id = v.vuln_id
CROSS JOIN LATERAL (SELECT coalesce(nullif(v.fixed_version, ''), (`+oldFixes+`) ->> v.package_name, '') AS version) fix
WHERE v.source = 'sbom' AND NOT v.suppressed AND v.package_name = $1 AND a.managed = ''
GROUP BY ag.agent_id, ag.hostname, ag.os, c.version, a.path, a.owner
ORDER BY ag.agent_id, a.path LIMIT $2`, name, limit)
	if err != nil {
		return nil, fmt.Errorf("list vulnerable component places: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[VulnerableComponentPlace])
}
