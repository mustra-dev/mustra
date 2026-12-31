package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

type scimAnswer struct {
	ID           string           `json:"id"`
	TotalResults int              `json:"totalResults"`
	Resources    []map[string]any `json:"Resources"`
}

// An identity provider looks an account up before it creates one, and takes
// the answer at its word.
func TestSCIMFindsAndCreatesWhatWasAsked(t *testing.T) {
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
	call := func(method, path, body string) (int, scimAnswer) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var a scimAnswer
		if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return rec.Code, a
	}
	find := func(kind, filter string) (int, scimAnswer) {
		t.Helper()
		return call(http.MethodGet, "/"+kind+"?filter="+url.QueryEscape(filter), "")
	}
	mark := idgen.New("scim-")

	// Neither user and neither group has an externalId, which is optional.
	ids := map[string]string{}
	for _, n := range []string{"alice", "bob"} {
		code, a := call(http.MethodPost, "/Users", `{"userName":"`+n+`-`+mark+`","active":true}`)
		if code != http.StatusCreated {
			t.Fatalf("create %s without externalId: %d", n, code)
		}
		ids[n] = a.ID
		t.Cleanup(func() { _ = st.DeleteUser(context.Background(), a.ID) })
		code, g := call(http.MethodPost, "/Groups", `{"displayName":"`+n+`s-`+mark+`"}`)
		if code != http.StatusCreated {
			t.Fatalf("create group %ss without externalId: %d", n, code)
		}
		ids[n+"s"] = g.ID
		t.Cleanup(func() { _ = st.DeleteGroup(context.Background(), g.ID) })
	}
	code, carol := call(http.MethodPost, "/Users", `{"userName":"carol-`+mark+`","externalId":"ext-`+mark+`","active":true}`)
	if code != http.StatusCreated {
		t.Fatalf("create carol: %d", code)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), carol.ID) })
	local, err := st.CreateGroup(ctx, idgen.New("grp-"), "", "console-"+mark)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteGroup(context.Background(), local.ID) })

	for _, c := range []struct{ kind, filter, want string }{
		{"Users", `userName eq "alice-` + mark + `"`, ids["alice"]},
		{"Users", `username EQ "ALICE-` + mark + `"`, ids["alice"]},
		{"Users", `externalId eq "ext-` + mark + `"`, carol.ID},
		{"Users", `externalId eq "nobody-` + mark + `"`, ""},
		{"Users", `userName eq ""`, ""},
		{"Groups", `displayname eq "bobs-` + mark + `"`, ids["bobs"]},
		{"Groups", `externalId eq "nobody-` + mark + `"`, ""},
		// Created in the console: not there, and not counted.
		{"Groups", `displayName eq "console-` + mark + `"`, ""},
	} {
		code, a := find(c.kind, c.filter)
		want := 1
		if c.want == "" {
			want = 0
		}
		if code != http.StatusOK || a.TotalResults != want || len(a.Resources) != want || want == 1 && a.Resources[0]["id"] != c.want {
			t.Errorf("%s: %d, %d results %v, want %q", c.filter, code, a.TotalResults, a.Resources, c.want)
		}
	}
	for kind, filter := range map[string]string{"Users": `emails.value eq "x"`, "Groups": `id eq "x" or members eq "y"`} {
		if code, a := find(kind, filter); code != http.StatusBadRequest {
			t.Errorf("%s: %d with %d results, want a refusal", filter, code, a.TotalResults)
		}
	}

	// Entra ID asks whether one person is in one group.
	if code, _ := call(http.MethodPatch, "/Groups/"+ids["alices"], `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+ids["alice"]+`"}]}]}`); code != http.StatusOK {
		t.Fatalf("add alice: %d", code)
	}
	if err := st.AddGroupMember(ctx, local.ID, ids["alice"]); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		group, user string
		want        int
	}{{ids["alices"], ids["alice"], 1}, {ids["alices"], ids["bob"], 0}, {ids["bobs"], ids["alice"], 0}, {"nothing", ids["alice"], 0}, {local.ID, ids["alice"], 0}} {
		code, a := find("Groups", `id eq "`+c.group+`" and members eq "`+c.user+`"`)
		if code != http.StatusOK || a.TotalResults != c.want || len(a.Resources) != c.want || c.want == 1 && a.Resources[0]["id"] != c.group {
			t.Errorf("%s in %s: %d, %+v, want %d", c.user, c.group, code, a, c.want)
		}
	}

	// What a client reads first to learn what there is.
	for path, want := range map[string]string{"/Schemas": "urn:ietf:params:scim:schemas:core:2.0:User", "/ResourceTypes": "User"} {
		code, a := call(http.MethodGet, path, "")
		if code != http.StatusOK || a.TotalResults != 2 || len(a.Resources) != 2 || a.Resources[0]["id"] != want {
			t.Errorf("%s: %d %+v", path, code, a)
		}
		if code, a := call(http.MethodGet, path+"/"+want, ""); code != http.StatusOK || a.ID != want {
			t.Errorf("%s/%s: %d %+v", path, want, code, a)
		}
		if code, _ := call(http.MethodGet, path+"/other", ""); code != http.StatusNotFound {
			t.Errorf("%s/other: %d", path, code)
		}
	}

	// The same person in other letters is not a second account.
	if code, a := call(http.MethodPost, "/Users", `{"userName":"Alice-`+mark+`","active":true}`); code != http.StatusOK || a.ID != ids["alice"] {
		t.Errorf("create in other letter case: %d %s, want %s", code, a.ID, ids["alice"])
	}
}
