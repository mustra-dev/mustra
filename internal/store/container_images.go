package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/proto"
)

// ContainerImage is an image one endpoint runs containers of, and what the
// endpoint found in it.
type ContainerImage struct {
	ID         int64
	AgentID    string
	Engine     string
	EngineUser string
	ImageID    string
	Names      []string
	Containers []string
	ReadAt     *time.Time
	Incomplete string
	Changed    bool
	ContentID  int64
	// Content is filled in when storing one; when listing, without its lists.
	Content ContainerImageContent
}

// ContainerImageContent is what is installed in an image, shared by every
// image with the same.
type ContainerImageContent struct {
	ID        int64
	OSID      string
	OSVersion string
	OSName    string
	// Architecture is what the image was built for, as Go names it; empty
	// from an agent that does not say.
	Architecture string
	Packages     []proto.SBOMImagePackage
	Components   []proto.SBOMComponent
	// PackageCount and ComponentCount are the lengths of the lists, also when
	// those were not loaded.
	PackageCount   int
	ComponentCount int
	// OnlyListed is how many components are of an ecosystem without a
	// vulnerability source; set when listing images.
	OnlyListed int
	// PackagesUnmatched: the vulnerability sources have nothing about the
	// distribution or its release, so its packages were not looked up.
	PackagesUnmatched bool
	// UnmatchedReason is why they, or some of them, were not.
	UnmatchedReason string
	// EPELUnmatched is why its packages from EPEL were not, and OtherVendors
	// names the ones whose vendor no source covers.
	EPELUnmatched, OtherVendors string
	// MatchedAt is when the vulnerability scan last looked it up; nil before
	// the first time.
	MatchedAt *time.Time
}

// containerImagesKeptFor is how long images stay when an endpoint's scans stop
// mentioning any: its engine may be down for a while, or its agent have been
// told not to read them.
const containerImagesKeptFor = "7 days"

func replaceContainerImages(ctx context.Context, tx pgx.Tx, agentID string, images []ContainerImage) error {
	if images == nil {
		if _, err := tx.Exec(ctx, `DELETE FROM container_images WHERE agent_id = $1 AND reported_at < now() - $2::interval`, agentID, containerImagesKeptFor); err != nil {
			return fmt.Errorf("expire container images: %w", err)
		}
		return nil
	}
	keep := make([]int64, 0, len(images))
	for _, im := range images {
		contentID, err := storeImageContent(ctx, tx, im.Content)
		if err != nil {
			return err
		}
		names, _ := json.Marshal(nonNilStrings(im.Names))
		containers, _ := json.Marshal(nonNilStrings(im.Containers))
		var id int64
		if err := tx.QueryRow(ctx, `
INSERT INTO container_images (agent_id, engine, engine_user, image_id, content_id, names, containers, read_at, incomplete, changed)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (agent_id, engine, engine_user, image_id) DO UPDATE SET content_id = EXCLUDED.content_id, names = EXCLUDED.names,
  containers = EXCLUDED.containers, read_at = EXCLUDED.read_at, incomplete = EXCLUDED.incomplete, changed = EXCLUDED.changed, reported_at = now()
RETURNING id`, agentID, im.Engine, im.EngineUser, im.ImageID, contentID, names, containers, im.ReadAt, im.Incomplete, im.Changed).Scan(&id); err != nil {
			return fmt.Errorf("store container image: %w", err)
		}
		keep = append(keep, id)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM container_images WHERE agent_id = $1 AND NOT id = ANY($2)`, agentID, keep); err != nil {
		return fmt.Errorf("drop container images no longer run: %w", err)
	}
	return nil
}

func storeImageContent(ctx context.Context, tx pgx.Tx, c ContainerImageContent) (int64, error) {
	if c.Packages == nil {
		c.Packages = []proto.SBOMImagePackage{}
	}
	if c.Components == nil {
		c.Components = []proto.SBOMComponent{}
	}
	packages, err := json.Marshal(c.Packages)
	if err != nil {
		return 0, err
	}
	components, err := json.Marshal(c.Components)
	if err != nil {
		return 0, err
	}
	parts := []any{c.OSID, c.OSVersion, c.OSName, json.RawMessage(packages), json.RawMessage(components)}
	if c.Architecture != "" { // without one the digest is what it was before there were any
		parts = append(parts, c.Architecture)
	}
	whole, err := json.Marshal(parts)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(whole)
	digest := hex.EncodeToString(sum[:])
	// The caller holds sbomIdentityLock, so a row found here is not pruned
	// before the image that points at it is stored.
	var id int64
	err = tx.QueryRow(ctx, `WITH added AS (
  INSERT INTO container_image_contents (digest, os_id, os_version, os_name, packages, components, architecture) VALUES ($1, $2, $3, $4, $5, $6, $7)
  ON CONFLICT (digest) DO NOTHING RETURNING id)
SELECT id FROM added UNION ALL SELECT id FROM container_image_contents WHERE digest = $1 LIMIT 1`,
		digest, c.OSID, c.OSVersion, c.OSName, packages, components, c.Architecture).Scan(&id)
	if err == pgx.ErrNoRows {
		// Another report added it after this statement's snapshot.
		err = tx.QueryRow(ctx, `SELECT id FROM container_image_contents WHERE digest = $1`, digest).Scan(&id)
	}
	if err != nil {
		return 0, fmt.Errorf("store container image contents: %w", err)
	}
	return id, nil
}

// ListContainerImages returns the images endpoints run, without their lists:
// every endpoint's, or one's when agentID is not empty.
func (s *Store) ListContainerImages(ctx context.Context, agentID string) ([]ContainerImage, error) {
	rows, err := s.pool.Query(ctx, `
SELECT i.id, i.agent_id, i.engine, i.engine_user, i.image_id, i.names, i.containers, i.read_at, i.incomplete, i.changed, i.content_id,
       c.id, c.os_id, c.os_version, c.os_name, jsonb_array_length(c.packages), jsonb_array_length(c.components),
       jsonb_array_length(jsonb_path_query_array(c.components, '$[*] ? (@.ecosystem == "Conda")')), c.packages_unmatched, c.unmatched_reason, c.epel_unmatched, c.other_vendors, c.architecture, c.matched_at
FROM container_images i JOIN container_image_contents c ON c.id = i.content_id
WHERE $1 = '' OR i.agent_id = $1 ORDER BY i.id`, agentID)
	if err != nil {
		return nil, fmt.Errorf("list container images: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ContainerImage, error) {
		var im ContainerImage
		c := &im.Content
		err := row.Scan(&im.ID, &im.AgentID, &im.Engine, &im.EngineUser, &im.ImageID, &im.Names, &im.Containers, &im.ReadAt, &im.Incomplete, &im.Changed, &im.ContentID,
			&c.ID, &c.OSID, &c.OSVersion, &c.OSName, &c.PackageCount, &c.ComponentCount, &c.OnlyListed, &c.PackagesUnmatched, &c.UnmatchedReason, &c.EPELUnmatched, &c.OtherVendors, &c.Architecture, &c.MatchedAt)
		return im, err
	})
}

// ListImageContents returns what is in the images in use, or only in the ones
// with the given IDs when ids is not nil.
func (s *Store) ListImageContents(ctx context.Context, ids []int64) ([]ContainerImageContent, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.os_id, c.os_version, c.os_name, c.packages, c.components, c.packages_unmatched, c.unmatched_reason, c.epel_unmatched, c.other_vendors, c.architecture, c.matched_at FROM container_image_contents c
WHERE ($1::bigint[] IS NULL OR c.id = ANY($1)) AND EXISTS (SELECT 1 FROM container_images i WHERE i.content_id = c.id) ORDER BY c.id`, ids)
	if err != nil {
		return nil, fmt.Errorf("list container image contents: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ContainerImageContent, error) {
		var c ContainerImageContent
		err := row.Scan(&c.ID, &c.OSID, &c.OSVersion, &c.OSName, &c.Packages, &c.Components, &c.PackagesUnmatched, &c.UnmatchedReason, &c.EPELUnmatched, &c.OtherVendors, &c.Architecture, &c.MatchedAt)
		c.PackageCount, c.ComponentCount = len(c.Packages), len(c.Components)
		return c, err
	})
}

// ImageVulnerability is one known vulnerability of one package in an image.
// Ecosystem is empty for a distribution package.
type ImageVulnerability struct {
	Ecosystem        string
	PackageName      string
	PackageVersion   string
	VulnID           string
	Severity         string
	Suppressed       bool
	SuppressedReason string
	FixedVersion     string // for the image's own release, when known
}

// ImageMatch is how far the packages in an image could be looked up; see
// ContainerImageContent.
type ImageMatch struct {
	PackagesUnmatched bool
	UnmatchedReason   string
	EPELUnmatched     string
	OtherVendors      string
}

// ReplaceImageVulnerabilities records what a vulnerability scan found for one
// image's contents, and that it looked.
func (s *Store) ReplaceImageVulnerabilities(ctx context.Context, contentID int64, match ImageMatch, found []ImageVulnerability) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin replace image vulnerabilities: %w", err)
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE container_image_contents SET matched_at = now(), packages_unmatched = $2, unmatched_reason = $3, epel_unmatched = $4, other_vendors = $5 WHERE id = $1`,
		contentID, match.PackagesUnmatched, match.UnmatchedReason, match.EPELUnmatched, match.OtherVendors)
	if err != nil {
		return fmt.Errorf("mark image contents matched: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil // no endpoint runs it any more
	}
	if _, err := tx.Exec(ctx, `DELETE FROM container_image_vulnerabilities WHERE content_id = $1`, contentID); err != nil {
		return fmt.Errorf("clear image vulnerabilities: %w", err)
	}
	n := len(found)
	eco, name, version, vuln := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	severity, suppressed, reason, fixed := make([]string, n), make([]bool, n), make([]string, n), make([]string, n)
	for i, v := range found {
		eco[i], name[i], version[i], vuln[i] = v.Ecosystem, v.PackageName, v.PackageVersion, v.VulnID
		severity[i], suppressed[i], reason[i], fixed[i] = v.Severity, v.Suppressed, v.SuppressedReason, v.FixedVersion
	}
	if _, err := tx.Exec(ctx, `INSERT INTO container_image_vulnerabilities
  (content_id, ecosystem, package_name, package_version, vuln_id, severity, suppressed, suppressed_reason, fixed_version)
SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bool[], $8::text[], $9::text[]) ON CONFLICT DO NOTHING`,
		contentID, eco, name, version, vuln, severity, suppressed, reason, fixed); err != nil {
		return fmt.Errorf("insert image vulnerabilities: %w", err)
	}
	return tx.Commit(ctx)
}

// ListImageVulnerabilities returns the vulnerabilities of one image's contents.
func (s *Store) ListImageVulnerabilities(ctx context.Context, contentID int64) ([]ImageVulnerability, error) {
	rows, err := s.pool.Query(ctx, `SELECT ecosystem, package_name, package_version, vuln_id, severity, suppressed, suppressed_reason, fixed_version
FROM container_image_vulnerabilities WHERE content_id = $1 ORDER BY ecosystem, package_name, package_version, vuln_id`, contentID)
	if err != nil {
		return nil, fmt.Errorf("list image vulnerabilities: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ImageVulnerability])
}

// ImageVulnerabilityCount is how many distinct vulnerabilities of a severity
// an image has.
type ImageVulnerabilityCount struct {
	Severity   string
	Suppressed bool
	Count      int
}

// CountImageVulnerabilities counts by content. A vulnerability in several
// packages counts once, and as open when it is open in any of them.
func (s *Store) CountImageVulnerabilities(ctx context.Context, contentIDs []int64) (map[int64][]ImageVulnerabilityCount, error) {
	rows, err := s.pool.Query(ctx, `SELECT content_id, severity, suppressed, count(*) FROM (
  SELECT DISTINCT ON (content_id, vuln_id) content_id, vuln_id, severity, suppressed
  FROM container_image_vulnerabilities WHERE content_id = ANY($1) ORDER BY content_id, vuln_id, suppressed) v
GROUP BY content_id, severity, suppressed`, contentIDs)
	if err != nil {
		return nil, fmt.Errorf("count image vulnerabilities: %w", err)
	}
	defer rows.Close()
	out := map[int64][]ImageVulnerabilityCount{}
	for rows.Next() {
		var id int64
		var c ImageVulnerabilityCount
		if err := rows.Scan(&id, &c.Severity, &c.Suppressed, &c.Count); err != nil {
			return nil, fmt.Errorf("scan image vulnerability count: %w", err)
		}
		out[id] = append(out[id], c)
	}
	return out, rows.Err()
}

// OpenImageVulnerability is a vulnerability of an image that nothing says
// needs no action, with what is known of it.
type OpenImageVulnerability struct {
	ContentID      int64
	Ecosystem      string
	PackageName    string
	PackageVersion string
	VulnID         string
	Severity       string
	FixedVersion   string
	CVEIDs         []string
}

// ListOpenImageVulnerabilities returns those of every image in use.
func (s *Store) ListOpenImageVulnerabilities(ctx context.Context) ([]OpenImageVulnerability, error) {
	rows, err := s.pool.Query(ctx, `SELECT v.content_id, v.ecosystem, v.package_name, v.package_version, v.vuln_id, v.severity,
  coalesce(nullif(v.fixed_version, ''), CASE WHEN v.ecosystem <> '' THEN (`+oldFixes+`) ->> v.package_name END, ''), coalesce(d.cve_ids, '{}')
FROM container_image_vulnerabilities v LEFT JOIN vuln_details_cache d ON d.vuln_id = v.vuln_id
WHERE NOT v.suppressed AND EXISTS (SELECT 1 FROM container_images i WHERE i.content_id = v.content_id)
ORDER BY v.content_id, v.ecosystem, v.package_name, v.package_version, v.vuln_id`)
	if err != nil {
		return nil, fmt.Errorf("list open image vulnerabilities: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[OpenImageVulnerability])
}

// ImageComponent is a package or component in an image's contents. Ecosystem
// is empty for a package of the distribution OSID.
type ImageComponent struct {
	ContentID int64
	Ecosystem string
	OSID      string
	Name      string
	Version   string
}

// SearchImageComponents returns what is in the given contents and matches the
// search, which does not look at f.AgentIDs.
func (s *Store) SearchImageComponents(ctx context.Context, contentIDs []int64, f SBOMSearch) ([]ImageComponent, error) {
	like := ""
	if n := strings.TrimSpace(f.Name); n != "" {
		like = "%" + escapeLike(strings.ToLower(n)) + "%"
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT * FROM (
  SELECT c.id, '' AS ecosystem, c.os_id, p.name, p.version
  FROM container_image_contents c, jsonb_to_recordset(c.packages) AS p(name text, version text)
  WHERE c.id = ANY($1) AND $3 = ''
  UNION ALL
  SELECT c.id, p.ecosystem, '', p.name, p.version
  FROM container_image_contents c, jsonb_to_recordset(c.components) AS p(ecosystem text, name text, version text)
  WHERE c.id = ANY($1) AND ($3 = '' OR p.ecosystem = $3)) x
WHERE $2 = '' OR lower(name) LIKE $2
ORDER BY name, version, ecosystem, os_id, id LIMIT $4`, contentIDs, like, f.Ecosystem, f.Limit)
	if err != nil {
		return nil, fmt.Errorf("search image components: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ImageComponent])
}
