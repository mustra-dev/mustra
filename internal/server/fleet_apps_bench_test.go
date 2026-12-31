package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/store"
)

var benchAppsSeeded = benchSeeded

// benchApps is benchFleet with 300 applications on each endpoint, also in
// the software inventory with two weeks of usage, and three dynamic groups
// of which one asks about applications.
func benchApps(b *testing.B) (*Server, *pgx.Conn) {
	s, conn := benchFleet(b)
	if benchAppsSeeded {
		return s, conn
	}
	benchAppsSeeded = true
	for _, q := range []string{
		`TRUNCATE software_presence, software_usage_days, computer_groups CASCADE`,
		`INSERT INTO agent_sensor_data (agent_id, sensor, collected_at, data)
		 SELECT 'agt-bench-' || i, 'installed_apps', now(), (SELECT jsonb_agg(jsonb_build_object('name', 'application ' || (i * 13 + j * 7) % 3000,
		   'version', '1.' || (i + j) % 9 || '.3-4ubuntu5', 'publisher', 'Vendor ' || (i * 13 + j * 7) % 3000 % 40, 'source', 'dpkg', 'install_date', '2026-01-02'))
		   FROM generate_series(1, 300) j) FROM generate_series(1, 5000) i`,
		`INSERT INTO software_presence (agent_id, product_key, name, vendor, version)
		 SELECT DISTINCT ON (1, 2) 'agt-bench-' || i, 'application ' || (i * 13 + j * 7) % 3000, 'application ' || (i * 13 + j * 7) % 3000, 'Vendor ' || (i * 13 + j * 7) % 3000 % 40, '1.' || (i + j) % 9
		 FROM generate_series(1, 5000) i, generate_series(1, 300) j`,
		`INSERT INTO software_usage_days (agent_id, day, exe, launches)
		 SELECT 'agt-bench-' || i, current_date - d, 'application ' || (i * 13 + j * 7) % 3000, 3
		 FROM generate_series(1, 5000) i, generate_series(1, 5) j, generate_series(0, 13) d ON CONFLICT DO NOTHING`,
		`INSERT INTO computer_groups (id, name, kind, match_mode, rules, created_by) VALUES
		 ('cgrp-b1', 'bench linux', 'dynamic', 'all', '[{"field":"os","op":"equals","value":"linux"}]', 'bench'),
		 ('cgrp-b2', 'bench apps', 'dynamic', 'all', '[{"field":"installed_apps.name","op":"contains","value":"cation 77"}]', 'bench'),
		 ('cgrp-b3', 'bench patches', 'dynamic', 'any', '[{"field":"patches.name","op":"equals","value":"package-9"}]', 'bench')`,
		`ANALYZE`,
	} {
		if _, err := conn.Exec(context.Background(), q); err != nil {
			b.Fatal(q[:60], err)
		}
	}
	return s, conn
}

// The views that read every endpoint's applications:
//
//	MUSTRA_BENCH_FLEET_DSN=… go test ./internal/server -run '^$' -bench 'FleetApps' -benchtime 3x
func BenchmarkFleetApps(b *testing.B) {
	get := func(h http.HandlerFunc, target string, least int) func(b *testing.B) {
		return func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				w := httptest.NewRecorder()
				h(w, httptest.NewRequest(http.MethodGet, target, nil))
				if w.Code != http.StatusOK || w.Body.Len() < least {
					b.Fatalf("status %d, %d bytes", w.Code, w.Body.Len())
				}
			}
		}
	}
	s, _ := benchApps(b)
	b.Run("discover", get(s.handleDiscoverSoftware, "/api/software/discover", 100<<10))
	b.Run("groups", get(s.handleListComputerGroups, "/api/groups", 1<<10))
	b.Run("inventory", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if inv, err := s.buildSwinventory(context.Background(), 30); err != nil || len(inv.products) != 3000 {
				b.Fatal(err)
			}
		}
	})
}

// What planning one endpoint of a run costs, asked alone and as one of many:
// a run over the fleet pays it 5,000 times.
func BenchmarkPlanEndpoint(b *testing.B) {
	s, _ := benchApps(b)
	for name, ctx := range map[string]context.Context{"alone": context.Background(), "in-a-run": withRunMemo(context.Background())} {
		b.Run("patches/"+name, func(b *testing.B) {
			for range b.N {
				if p, err := s.planPatches(ctx, []string{"agt-bench-7"}); err != nil || p["agt-bench-7"].Pending != 24 {
					b.Fatal(p, err)
				}
			}
		})
		b.Run("package-scope/"+name, func(b *testing.B) {
			for range b.N {
				if in, err := s.agentsInGroups(ctx, []string{"cgrp-b1"}); err != nil || len(in) != 5000 {
					b.Fatal(len(in), err)
				}
			}
		})
	}
	b.Run("applicability", func(b *testing.B) {
		for range b.N {
			if rows, _, err := s.applicability(context.Background(), store.SoftwarePackage{Name: "x"}); err != nil || len(rows) != 5000 {
				b.Fatal(len(rows), err)
			}
		}
	})
}
