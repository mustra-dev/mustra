package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

// What an identity provider changes about a person arrives, in the shapes
// Entra ID, Okta and Authentik send, and what cannot be applied is refused
// rather than answered with success.
func TestSCIMChangesAttributes(t *testing.T) {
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
	send := func(method, path, body string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	id, other := idgen.New("usr-"), idgen.New("usr-")
	for _, u := range []string{id, other} {
		if _, err := st.CreateSCIMUser(ctx, u, "ext-"+u, u, "old@example.com", "Old Name", true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteUser(context.Background(), u) })
	}
	type want struct{ user, name, mail, ext string }
	start := want{id, "Old Name", "old@example.com", "ext-" + id}
	with := func(f func(*want)) want { w := start; f(&w); return w }
	renamed := id + "-new"
	core := "urn:ietf:params:scim:schemas:core:2.0:User:"
	for _, c := range []struct {
		op   string
		code int
		want want
	}{
		{`{"op":"Replace","path":"userName","value":"` + renamed + `"}`, 200, with(func(w *want) { w.user = renamed })},
		{`{"op":"replace","path":"` + core + `username","value":"` + renamed + `"}`, 200, with(func(w *want) { w.user = renamed })},
		{`{"op":"Replace","path":"emails[type eq \"work\"].value","value":"new@example.com"}`, 200, with(func(w *want) { w.mail = "new@example.com" })},
		{`{"op":"replace","path":"emails","value":[{"value":"a@example.com","type":"home"},{"value":"b@example.com","primary":true}]}`, 200, with(func(w *want) { w.mail = "b@example.com" })},
		{`{"op":"replace","path":"emails[type eq \"home\"].value","value":"home@example.com"}`, 200, start},
		{`{"op":"replace","value":{"displayName":"New","name":{"formatted":"Other"},"externalId":"e-` + id + `"}}`, 200, with(func(w *want) { w.name, w.ext = "New", "e-"+id })},
		{`{"op":"replace","path":"name.formatted","value":"New"}`, 200, with(func(w *want) { w.name = "New" })},
		{`{"op":"remove","path":"displayName"}`, 200, with(func(w *want) { w.name = "" })},
		{`{"op":"replace","path":"title","value":"x"}`, 200, start},
		{`{"op":"replace","path":"displayName","value":7}`, 400, start},
		{`{"op":"remove","path":"userName"}`, 400, start},
		// The first of two is not kept when the second is refused.
		{`{"op":"replace","path":"displayName","value":"New"},{"op":"replace","path":"userName","value":""}`, 400, start},
		{`{"op":"replace","path":"userName","value":"` + other + `"}`, 409, start},
	} {
		if _, err := st.ReplaceSCIMUser(ctx, id, start.ext, start.user, start.mail, start.name, true); err != nil {
			t.Fatal(err)
		}
		if code := send("PATCH", "/Users/"+id, `{"Operations":[`+c.op+`]}`); code != c.code {
			t.Errorf("%s: %d, want %d", c.op, code, c.code)
		}
		u, err := st.GetUserByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got := (want{u.Username, u.DisplayName, u.Email, u.ExternalID}); got != c.want || !u.Active {
			t.Errorf("%s: %+v active %v, want %+v", c.op, got, u.Active, c.want)
		}
	}

	if code := send("PUT", "/Users/"+id, `{"displayName":"X","active":true}`); code != 400 {
		t.Errorf("a PUT without a user name answered %d", code)
	}
	body, _ := json.Marshal(map[string]any{"userName": id, "externalId": "put-" + id, "active": true})
	if code := send("PUT", "/Users/"+id, string(body)); code != 200 {
		t.Errorf("PUT answered %d", code)
	}
	if u, err := st.GetUserByID(ctx, id); err != nil || u.ExternalID != "put-"+id || u.Username != id {
		t.Errorf("after the PUT %+v %v", u, err)
	}

	g, err := st.CreateGroup(ctx, idgen.New("grp-"), idgen.New("ext-"), idgen.New("g-"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteGroup(context.Background(), g.ID) })
	if err := st.MarkGroupSCIMManaged(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if code := send("PUT", "/Groups/"+g.ID, `{"members":[]}`); code != 400 {
		t.Errorf("a group PUT without a name answered %d", code)
	}
	if code := send("PATCH", "/Groups/"+g.ID, `{"Operations":[{"op":"replace","path":"displayName","value":""}]}`); code != 400 {
		t.Errorf("a group renamed to nothing answered %d", code)
	}
	if got, err := st.GetGroup(ctx, g.ID); err != nil || got.DisplayName != g.DisplayName {
		t.Errorf("group is now %+v %v", got, err)
	}
}
