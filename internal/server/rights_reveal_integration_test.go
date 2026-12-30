package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestRevealRuleChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	const save, del = "POST /api/reveal/rules", "DELETE /api/reveal/rules/{id}"
	const saveSet, putSet, delSet = "POST /api/reveal/rule-sets", "PUT /api/reveal/rule-sets/{id}", "DELETE /api/reveal/rule-sets/{id}"
	rule := `"name":"mine","roots":{"linux":["/home"]},"pattern_ids":["email"],"interval_hours":24,"group_ids":["` + f.mineGroup + `"]}`
	set := func(ruleID string) string {
		return `{"name":"mine","enabled":true,"rule_ids":["` + ruleID + `"],"group_ids":["` + f.mineGroup + `"]}`
	}
	ruleSet := func(rule, group string) string {
		rs := store.RevealRuleSet{ID: idgen.New("rset-"), Name: "rights", RuleIDs: []string{rule}, GroupIDs: []string{group}, Enabled: true, CreatedBy: "test"}
		f.must(f.st.UpsertRevealRuleSet(f.ctx, rs))
		f.after(func(ctx context.Context) { _ = f.st.DeleteRevealRuleSet(ctx, rs.ID) })
		return rs.ID
	}
	theirs, fleet, own := f.revealRule(f.bothGroup), f.revealRule(), f.revealRule(f.mineGroup)
	theirSet := ruleSet(theirs.ID, f.bothGroup)
	for what, id := range map[string]string{"a group's": theirs.ID, "the fleet's": fleet.ID} {
		f.refused(what, save, `{"id":"`+id+`",`+rule)
		f.refused(what, saveSet, set(id))
		f.refused(what, del, "", "id", id)
	}
	f.refused("take over their set", putSet, set(own.ID), "id", theirSet)
	f.refused("delete their set", delSet, "", "id", theirSet)
	if r, err := f.st.GetRevealRule(f.ctx, theirs.ID); err != nil || r == nil || !r.Enabled || r.GroupIDs[0] != f.bothGroup {
		t.Errorf("their rule is now %+v (%v)", r, err)
	}

	ownSet := ruleSet(own.ID, f.mineGroup)
	f.allowed("edit my rule", save, `{"id":"`+own.ID+`",`+rule)
	f.allowed("edit my set", putSet, set(own.ID), "id", ownSet)
	f.allowed("delete my set", delSet, "", "id", ownSet)
	f.allowed("delete my rule", del, "", "id", own.ID)

	// A rule runs with its author's rights, so the author is not the body's to say.
	id := idgen.New("rvl-")
	f.allowed("a new rule under a chosen ID", save, `{"id":"`+id+`","created_by":"`+f.requester.Username+`",`+rule)
	f.after(func(ctx context.Context) { _ = f.st.DeleteRevealRule(ctx, id) })
	if r, err := f.st.GetRevealRule(f.ctx, id); err != nil || r == nil || r.CreatedBy != f.op.Username {
		t.Errorf("the new rule is %+v (%v), want its author %s", r, err, f.op.Username)
	}

	// A quick search names no group; it reached the endpoints it scanned.
	for agent, refused := range map[string]bool{f.mine: false, f.other: true} {
		quick := f.revealRule()
		quick.Kind = "quick"
		f.must(f.st.UpsertRevealRule(f.ctx, quick))
		f.must(f.st.MarkRevealDispatched(f.ctx, quick.ID, agent, idgen.New("scan-"), ""))
		if refused {
			f.refused("a quick search elsewhere", del, "", "id", quick.ID)
		} else {
			f.allowed("a quick search of my own", del, "", "id", quick.ID)
		}
	}
}
