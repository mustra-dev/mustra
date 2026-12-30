package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestPatchListChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	policy := func(groups ...string) string {
		p := store.PatchPolicy{ID: idgen.New("ppl-"), Name: "rights", Kind: "block", Enabled: true, GroupIDs: append([]string{}, groups...), CreatedBy: "test"}
		f.must(f.st.UpsertPatchPolicy(f.ctx, p))
		f.after(func(ctx context.Context) { _ = f.st.DeletePatchPolicy(ctx, p.ID) })
		return p.ID
	}
	const put = "PUT /api/patch-policies/{id}"
	body := `{"name":"mine","kind":"block","group_ids":["` + f.mineGroup + `"],"rules":{"severities":["security"],"name_patterns":["x*"]}}`
	f.refused("a group's list", put, body, "id", policy(f.bothGroup))
	f.refused("the fleet's list", put, body, "id", policy())
	f.allowed("my list", put, body, "id", policy(f.mineGroup))

	const unassign, del = "DELETE /api/patches/list-assignments/{id}", "DELETE /api/patches/lists/{id}"
	assigned := func(a store.PatchListAssignment) (string, string) {
		pl, err := f.st.CreatePatchList(f.ctx, store.PatchList{ID: idgen.New("pl-"), Name: idgen.New("rights "), OSFamily: "apt", Repos: "deb http://localhost/ x main", CreatedBy: "test"})
		f.must(err)
		f.after(func(ctx context.Context) { _ = f.st.DeletePatchList(ctx, pl.ID) })
		a.ID, a.PatchListID, a.CreatedBy = idgen.New("pla-"), pl.ID, "test"
		_, err = f.st.CreatePatchListAssignment(f.ctx, a)
		f.must(err)
		return pl.ID, a.ID
	}
	f.sql(`UPDATE agents SET site = $2 WHERE agent_id = $1`, f.other, "site-"+f.host)
	for what, a := range map[string]store.PatchListAssignment{"an endpoint": {TargetAgent: f.other}, "a site": {TargetSite: "site-" + f.host}} {
		list, id := assigned(a)
		f.refused(what, unassign, "", "id", id)
		f.refused(what, del, "", "id", list)
	}
	list, id := assigned(store.PatchListAssignment{TargetAgent: f.mine})
	f.allowed("my assignment", unassign, "", "id", id)
	f.allowed("a list nothing uses", del, "", "id", list)
	list, _ = assigned(store.PatchListAssignment{TargetAgent: f.mine})
	f.allowed("a list only mine use", del, "", "id", list)
}

func TestClientProfileChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	profile := func(groups ...string) string {
		p := store.ClientProfile{ID: idgen.New("cpf-"), Name: "rights", GroupIDs: append([]string{}, groups...), UpgradeRing: 1, Enabled: true, CreatedBy: "test"}
		f.must(f.st.UpsertClientProfile(f.ctx, p))
		f.after(func(ctx context.Context) { _ = f.st.DeleteClientProfile(ctx, p.ID) })
		return p.ID
	}
	const put, del = "PUT /api/clients/profiles/{id}", "DELETE /api/clients/profiles/{id}"
	body := `{"name":"mine","upgrade_ring":1,"group_ids":["` + f.mineGroup + `"]}`
	for what, id := range map[string]string{"a group's": profile(f.bothGroup), "the fleet's": profile()} {
		f.refused(what, put, body, "id", id)
		f.refused(what, del, "", "id", id)
	}
	own := profile(f.mineGroup)
	f.allowed("mine", put, body, "id", own)
	f.allowed("mine", del, "", "id", own)
}
