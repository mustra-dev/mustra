package server

import (
	"context"
	"encoding/json"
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

// An identity provider that lost track of a group creates it again and takes
// the 200 for "stored as sent".
func TestSCIMCreateOfAnExistingGroupStoresWhatItSends(t *testing.T) {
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
	post := func(path, body string, want int) map[string]any {
		t.Helper()
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("POST %s %s: %d %s, want %d", path, body, rec.Code, rec.Body, want)
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	n := idgen.New("g-")
	person := func(name string) string {
		id := post("/Users", `{"userName":"`+name+n+`","active":true}`, 201)["id"].(string)
		t.Cleanup(func() { _ = st.DeleteUser(context.Background(), id) })
		return id
	}
	ann, ben := person("ann"), person("ben")
	local, err := st.UpsertLocalAdmin(ctx, "local"+n, "x")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), local.ID) })
	group := func(name, rest string, want int) string {
		t.Helper()
		id, _ := post("/Groups", `{"displayName":"`+name+n+`"`+rest+`}`, want)["id"].(string)
		if want == 201 {
			t.Cleanup(func() { _ = st.DeleteGroup(context.Background(), id) })
		}
		return id
	}
	gid := group("a", `,"externalId":"1`+n+`","members":[{"value":"`+ann+`"}]`, 201)
	group("b", `,"externalId":"taken`+n+`"`, 201)
	check := func(what, ext string, members ...string) {
		t.Helper()
		g, err := st.GetGroup(ctx, gid)
		if err != nil || g == nil {
			t.Fatal(err)
		}
		slices.Sort(members)
		if got, _ := st.ListGroupMemberIDs(ctx, gid); !slices.Equal(got, members) || g.ExternalID != ext+n {
			t.Errorf("%s: members %v external ID %q, want %v %q", what, got, g.ExternalID, members, ext+n)
		}
	}

	group("a", "", 200)
	check("nothing sent", "1", ann)
	group("a", `,"externalId":"2`+n+`","members":[{"value":"`+ben+`"},{"value":"`+local.ID+`"}]`, 200)
	check("both sent, with an account SCIM does not manage", "2", ben)
	group("a", `,"externalId":"taken`+n+`","members":[{"value":"`+ann+`"}]`, 409)
	check("another group's external ID", "2", ben)
}
