package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// The tool counts in the database. What it says is what the list of every
// result says, exceptions included, and an excepted check is not failing.
func TestMCPHardeningSaysWhatTheResultsSay(t *testing.T) {
	f := newMCPFixture(t)
	other := "agt-" + idgen.New("mcpb-")
	if err := f.st.UpsertOnRegister(f.ctx, other, proto.AgentInfo{Hostname: other, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	group := idgen.New("cgrp-")
	if _, err := testPool(t).Exec(f.ctx, `INSERT INTO computer_groups (id, name, kind, match_mode, rules, created_by) VALUES ($1,$1,'dynamic','all',jsonb_build_array(jsonb_build_object('field','hostname','op','equals','value',$2::text)),'t')`, group, other); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	titles := idgen.New("T")
	for _, e := range []store.ComplianceException{
		{Title: titles + " everywhere 1", Reason: "r"}, {Title: titles + " some 2", GroupID: group, Reason: "r"}, {Title: titles + " over 3", Reason: "r", ExpiresAt: &past},
	} {
		e.ID = idgen.New("cex-")
		if _, err := f.st.CreateComplianceException(f.ctx, e); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.st.DeleteComplianceException(f.ctx, e.ID) })
	}
	t.Cleanup(func() {
		_ = f.st.DeleteAgent(f.ctx, other)
		_, _ = testPool(t).Exec(f.ctx, `DELETE FROM computer_groups WHERE id=$1`, group)
	})
	for a, agent := range []string{f.agent, other} {
		for i, name := range []string{" plain 0", "  EVERYWHERE 1. ", " some 2", " over 3", " plain 4", " plain 5", " plain 6"} {
			if _, err := testPool(t).Exec(f.ctx, `INSERT INTO compliance_results (agent_id, policy_id, check_id, title, severity, state, detail) VALUES ($1,'pol-hunt',$2,$3,$4,$5,'d')`,
				agent, fmt.Sprint("c", i), titles+name, []string{"high", "low", "medium"}[i%3], []string{"fail", "fail", "fail", "unknown", "pass"}[(i+a)%5]); err != nil {
				t.Fatal(err)
			}
		}
	}
	all, err := f.st.ListComplianceResults(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.exceptResults(f.ctx, all); err != nil {
		t.Fatal(err)
	}
	ctx := mcpTokenCtx(auth.PermFleetRead)
	for _, only := range []string{"", f.agent, other} {
		for _, limit := range []int{1, 3, 200} {
			states, want, total := map[string]int{}, []string{}, 0
			for _, r := range all {
				if only != "" && r.AgentID != only {
					continue
				}
				states[r.State]++
				if r.State == "fail" || r.State == "unknown" {
					if total++; total <= limit {
						want = append(want, r.AgentID+r.CheckID)
					}
				}
			}
			args := fmt.Sprintf(`{"limit":%d}`, limit)
			if only != "" {
				args = fmt.Sprintf(`{"limit":%d,"agent_id":%q}`, limit, only)
			}
			var got mcpHardening
			if err := json.Unmarshal([]byte(toolText(f.call(ctx, "get_hardening", args))), &got); err != nil {
				t.Fatal(err)
			}
			listed := []string{}
			for _, r := range got.Failing {
				listed = append(listed, r.AgentID+r.CheckID)
			}
			if !maps.Equal(got.States, states) || got.Total != total || !slices.Equal(listed, want) || total > limit && !got.Truncated {
				t.Errorf("%s: %v, %d, %v, cut %v; want %v, %d, %v", args, got.States, got.Total, listed, got.Truncated, states, total, want)
			}
		}
		// The scores of the Comply page come from the same counts.
		tallies, _, err := f.s.complianceTallies(f.ctx, only)
		if err != nil {
			t.Fatal(err)
		}
		for k, tally := range tallies {
			var mine []store.ComplianceResult
			excepted := 0
			for _, r := range all {
				if r.AgentID == k.agentID && r.PolicyID == k.policyID {
					mine = append(mine, r)
					if r.State == stateExcepted {
						excepted++
					}
				}
			}
			score, pass, fail, unknown := hardeningScore(mine)
			if tally.score() != score || tally.pass != pass || tally.fail != fail || tally.unknown != unknown || tally.excepted != excepted {
				t.Errorf("%v: %+v, want %v %d %d %d %d", k, tally, score, pass, fail, unknown, excepted)
			}
		}
	}
}
