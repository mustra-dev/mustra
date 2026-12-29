package server

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

// What an identity provider takes away is taken away, however it spells the
// request; what cannot be read is refused instead of answered with success.
func TestSCIMPatchTakesAccessAway(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	token := strings.Repeat("t", scim.MinTokenLen)
	h := scim.New(st, token, slog.New(slog.DiscardHandler)).Routes()
	patch := func(path, ops string) int {
		req := httptest.NewRequest("PATCH", path, strings.NewReader(`{"Operations":[`+ops+`]}`))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	user := func() string {
		id := idgen.New("usr-")
		if _, err := st.CreateSCIMUser(ctx, id, id, id, "", "", true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteUser(context.Background(), id) })
		return id
	}
	a, b := user(), user()

	for _, c := range []struct {
		op     string
		code   int
		active bool
	}{
		{`{"op":"replace","path":"active","value":false}`, 200, false},
		{`{"op":"Replace","path":"active","value":"False"}`, 200, false},
		{`{"op":"replace","value":{"active":false}}`, 200, false},
		{`{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:Active","value":false}`, 200, false},
		{`{"op":"Replace","path":"active","value":"True"}`, 200, true},
		{`{"op":"replace","path":"title","value":"x"}`, 200, true},
		{`{"op":"replace","path":"active","value":"no"}`, 400, true},
		{`{"op":"disable","path":"active"}`, 400, true},
	} {
		if _, err := st.SetUserActive(ctx, a, true); err != nil {
			t.Fatal(err)
		}
		if code := patch("/Users/"+a, c.op); code != c.code {
			t.Errorf("%s: %d, want %d", c.op, code, c.code)
		}
		u, err := st.GetUserByID(ctx, a)
		if err != nil || u.Active != c.active {
			t.Errorf("%s: active %v %v, want %v", c.op, u.Active, err, c.active)
		}
	}

	g, err := st.CreateGroup(ctx, idgen.New("grp-"), idgen.New("ext-"), idgen.New("g-"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteGroup(context.Background(), g.ID) })
	if err := st.MarkGroupSCIMManaged(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		op   string
		code int
		left []string
	}{
		{`{"op":"Remove","path":"members","value":[{"value":"` + a + `"}]}`, 200, []string{b}},
		{`{"op":"Remove","path":"members[value eq \"` + a + `\"]"}`, 200, []string{b}},
		{`{"op":"remove","path":"Members","value":{"value":"` + a + `"}}`, 200, []string{b}},
		{`{"op":"replace","path":"members","value":[{"value":"` + b + `"}]}`, 200, []string{b}},
		{`{"op":"replace","value":{"members":[{"value":"` + b + `"}]}}`, 200, []string{b}},
		{`{"op":"replace","path":"members","value":[]}`, 200, nil},
		{`{"op":"remove","path":"members"}`, 200, nil},
		{`{"op":"remove","path":"members[value eq \"` + a + `\" or value eq \"` + b + `\"]"}`, 400, []string{a, b}},
		{`{"op":"replace","path":"members","value":"` + b + `"}`, 400, []string{a, b}},
		{`{"op":"remove"}`, 400, []string{a, b}},
		{`{"op":"replace","path":"externalId","value":"x"}`, 200, []string{a, b}},
	} {
		if err := st.ReplaceGroupMembers(ctx, g.ID, []string{a, b}); err != nil {
			t.Fatal(err)
		}
		if code := patch("/Groups/"+g.ID, c.op); code != c.code {
			t.Errorf("%s: %d, want %d", c.op, code, c.code)
		}
		left, err := st.ListGroupMemberIDs(ctx, g.ID)
		slices.Sort(left)
		slices.Sort(c.left)
		if err != nil || !slices.Equal(left, c.left) {
			t.Errorf("%s: left %v %v, want %v", c.op, left, err, c.left)
		}
	}
}
