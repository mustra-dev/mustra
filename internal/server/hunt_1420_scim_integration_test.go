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

func TestSCIMReactivationAndIDs(t *testing.T) {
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
	send := func(method, path, body string, want int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, rec.Code, rec.Body, want)
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	// A person assigned again: some providers create instead of patching.
	n := idgen.New("ann-")
	u := send("POST", "/Users", `{"userName":"`+n+`","externalId":"a-`+n+`","active":true,"name":{"givenName":"Ann","familyName":"Lee"},"emails":[{"value":"ann@example.com"}]}`, 201)
	id := u["id"].(string)
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), id) })
	if u["displayName"] != "Ann Lee" {
		t.Errorf("display name %v", u["displayName"])
	}
	send("PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
	if u = send("POST", "/Users", `{"userName":"`+n+`","active":false}`, 200); u["active"] != false {
		t.Error("a create of an inactive user activated the account")
	}
	u = send("POST", "/Users", `{"userName":"`+n+`","externalId":"b-`+n+`","active":true}`, 200)
	if u["active"] != true || u["id"] != id || u["externalId"] != "b-"+n || u["displayName"] != "Ann Lee" || u["emails"] == nil {
		t.Errorf("reactivated as %v", u)
	}
	// An account in use is handed back as it is.
	if u = send("POST", "/Users", `{"userName":"`+n+`","externalId":"c-`+n+`","active":true}`, 200); u["externalId"] != "b-"+n {
		t.Errorf("an active account was changed: %v", u)
	}
	// Refused for a local account, active or not.
	local, err := st.UpsertLocalAdmin(ctx, n+"-local", "x")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), local.ID) })
	if _, err := st.SetUserActive(ctx, local.ID, false); err != nil {
		t.Fatal(err)
	}
	send("POST", "/Users", `{"userName":"`+n+`-local","active":true}`, 409)

	for _, q := range []string{"count=0", "count=-1"} {
		l := send("GET", "/Users?"+q, "", 200)
		if l["itemsPerPage"] != 0.0 || l["totalResults"].(float64) < 1 || len(l["Resources"].([]any)) != 0 {
			t.Errorf("%s: %v", q, l)
		}
	}

	g := send("POST", "/Groups", `{"displayName":"g-`+n+`","externalId":"1-`+n+`"}`, 201)
	other := send("POST", "/Groups", `{"displayName":"h-`+n+`","externalId":"taken-`+n+`"}`, 201)
	gid := g["id"].(string)
	t.Cleanup(func() {
		_ = st.DeleteGroup(context.Background(), gid)
		_ = st.DeleteGroup(context.Background(), other["id"].(string))
	})
	patch := func(op string, code int) any {
		return send("PATCH", "/Groups/"+gid, `{"Operations":[`+op+`]}`, code)["externalId"]
	}
	if v := patch(`{"op":"Replace","path":"externalId","value":"2-`+n+`"}`, 200); v != "2-"+n {
		t.Errorf("PATCH externalId: %v", v)
	}
	if v := send("PUT", "/Groups/"+gid, `{"displayName":"g-`+n+`","externalId":"3-`+n+`"}`, 200)["externalId"]; v != "3-"+n {
		t.Errorf("PUT externalId: %v", v)
	}
	if v := send("PUT", "/Groups/"+gid, `{"displayName":"g-`+n+`"}`, 200)["externalId"]; v != "3-"+n {
		t.Errorf("PUT without externalId: %v", v)
	}
	patch(`{"op":"replace","path":"externalId","value":7}`, 400)
	patch(`{"op":"replace","path":"externalId","value":"taken-`+n+`"}`, 409)
	if v := patch(`{"op":"remove","path":"externalId"}`, 200); v != nil {
		t.Errorf("removed externalId: %v", v)
	}
}
