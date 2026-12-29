package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A role without content sets may use all content, so nothing but giving the
// role up may leave it without one.
func TestContentSetsThatLimitRolesHold(t *testing.T) {
	f := newMCPFixture(t)
	call := func(u *store.User, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(auth.WithUser(f.ctx, u), method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		f.s.routeLog.ServeMux.ServeHTTP(w, r)
		return w
	}
	want := func(what string, w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Errorf("%s: %d %s, want %d", what, w.Code, w.Body, code)
		}
	}
	set := func() string {
		t.Helper()
		c := store.ContentSet{ID: idgen.New("cs-"), Name: idgen.New("set-"), Contents: map[string][]string{"sensors": {"a"}}}
		if err := f.st.UpsertContentSet(f.ctx, c); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mdmTestExec(t, `DELETE FROM content_sets WHERE id = $1`, c.ID) })
		return c.ID
	}
	admin := &store.User{ID: idgen.New("usr-"), Username: "admin", IsAdmin: true, Active: true}
	held, free := set(), set()

	name := idgen.New("limited-")
	want("role with an unknown set", call(admin, "POST", "/api/admin/roles", `{"name":"`+name+`","permissions":[],"content_set_ids":["cs-gone"]}`), 400)
	roles, err := f.st.ListRoles(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range roles {
		if r.Name == name {
			t.Error("the refused role exists, without a limit")
		}
	}

	limited := f.scopedUser(f.staticGroup(f.agent), auth.PermSettingsManage)
	mine, err := f.st.ListUserRoleIDs(f.ctx, limited.ID)
	if err != nil || len(mine) != 1 {
		t.Fatal(mine, err)
	}
	if err := f.st.SetRoleContentSets(f.ctx, mine[0], []string{held}); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()

	want("widening one's own set", call(limited, "PUT", "/api/content-sets/"+held, `{"name":"x","contents":{"sensors":["a","b"]}}`), 403)
	want("deleting one's own set", call(limited, "DELETE", "/api/content-sets/"+held, ""), 403)
	want("editing a set no role holds", call(limited, "PUT", "/api/content-sets/"+free, `{"name":"y","contents":{}}`), 200)
	want("an administrator deleting a held set", call(admin, "DELETE", "/api/content-sets/"+held, ""), 409)
	if ids, unrestricted, err := f.st.ContentSetIDsForUser(f.ctx, limited.ID); err != nil || unrestricted || len(ids) != 1 {
		t.Errorf("the role is limited to %v (unrestricted %v) %v", ids, unrestricted, err)
	}
	want("an administrator editing a held set", call(admin, "PUT", "/api/content-sets/"+held, `{"name":"z","contents":{"sensors":["a"]}}`), 200)
	if err := f.st.SetRoleContentSets(context.Background(), mine[0], []string{free}); err != nil {
		t.Fatal(err)
	}
	want("deleting it once no role holds it", call(admin, "DELETE", "/api/content-sets/"+held, ""), 204)

	// A deleted computer group may stay in a role: it covers nobody.
	body, _ := json.Marshal(map[string]any{"name": idgen.New("r-"), "permissions": []string{}, "computer_group_ids": []string{"cgrp-gone"}})
	w := call(admin, "POST", "/api/admin/roles", string(body))
	want("role naming a deleted group", w, 200)
	var role store.Role
	_ = json.Unmarshal(w.Body.Bytes(), &role)
	t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
	if len(role.ComputerGroupIDs) != 1 {
		t.Errorf("groups %v", role.ComputerGroupIDs)
	}
}
