package store

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Two vulnerable versions of one library on an endpoint are both recorded,
// on a new database and on one whose key had no version yet. The upgrade
// keeps what is stored, and running it again changes nothing.
func TestVulnerableVersionsAreBothRecorded(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	admin, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// Its own schema: other packages' tests may be using the shared tables.
	name := "vulns_" + strings.ReplaceAll(idgen.New(""), "-", "")
	if _, err := admin.pool.Exec(ctx, `CREATE SCHEMA `+name); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.pool.Exec(ctx, `DROP SCHEMA `+name+` CASCADE`) }()
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	s, err := Open(ctx, dsn+sep+"search_path="+name)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const agent = "agt-versions"
	if err := s.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "versions", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	row := func(version string) AgentVulnerability {
		return AgentVulnerability{AgentID: agent, PackageName: "log4j-core", PackageVersion: version, VulnID: "GHSA-1",
			Severity: "critical", Source: "sbom", Ecosystem: "Maven"}
	}
	versions := func() string {
		t.Helper()
		rows, err := s.ListAllAgentVulnerabilities(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.PackageVersion[:min(len(r.PackageVersion), 6)])
		}
		return strings.Join(out, " ")
	}
	replace := func() {
		t.Helper()
		// The same version found twice stays one row.
		if err := s.ReplaceAgentVulnerabilities(ctx, agent, []AgentVulnerability{row("2.14.1"), row("2.15.0"), row("2.14.1")}); err != nil {
			t.Fatal(err)
		}
		if got := versions(); got != "2.14.1 2.15.0" {
			t.Fatalf("recorded versions: %q", got)
		}
	}
	replace()

	exec(`DELETE FROM agent_vulnerabilities`)
	exec(`ALTER TABLE agent_vulnerabilities DROP CONSTRAINT agent_vulnerabilities_pkey`)
	exec(`ALTER TABLE agent_vulnerabilities ADD PRIMARY KEY (agent_id, package_name, vuln_id)`)
	exec(`INSERT INTO agent_vulnerabilities (agent_id, package_name, package_version, vuln_id) VALUES ($1, 'log4j-core', '2.14.1', 'GHSA-1')`, agent)
	// Too long for an index entry, however well it compresses.
	exec(`INSERT INTO agent_vulnerabilities (agent_id, package_name, package_version, vuln_id)
		SELECT $1, 'odd', string_agg(md5(i::text), ''), 'GHSA-2' FROM generate_series(1, 400) i`, agent)
	for range 2 {
		exec(schemaSQL)
		if got := versions(); !strings.HasPrefix(got, "2.14.1 ") || strings.Count(got, " ") != 1 {
			t.Fatalf("after the upgrade: %q", got)
		}
	}
	replace()
}
