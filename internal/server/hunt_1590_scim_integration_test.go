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

// A create that says "inactive" about an account in use was answered with 200
// and the account as it was, so the provider took it for deactivated.
func TestSCIMCreateInactiveOfAnActiveAccount(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	st, err := store.Open(context.Background(), dsn)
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
			t.Errorf("%s %s %s: %d %s, want %d", method, path, body, rec.Code, rec.Body, want)
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	n := idgen.New("ann-")
	id, _ := send("POST", "/Users", `{"userName":"`+n+`","active":true}`, 201)["id"].(string)
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), id) })

	refused := send("POST", "/Users", `{"userName":"`+strings.ToUpper(n)+`","active":false}`, 409)
	if refused["scimType"] != "uniqueness" || refused["id"] != nil {
		t.Errorf("refusal: %v", refused)
	}
	if u := send("GET", "/Users/"+id, "", 200); u["active"] != true {
		t.Errorf("a refused create changed the account: %v", u)
	}
	// A create sent again, and one that does not speak of active at all,
	// still get the account.
	for _, body := range []string{`{"userName":"` + n + `","active":true}`, `{"userName":"` + n + `"}`, `{"userName":"` + n + `","active":null}`} {
		if u := send("POST", "/Users", body, 200); u["id"] != id || u["active"] != true {
			t.Errorf("%s: %v", body, u)
		}
	}
	// What the provider does next works, and then there is nothing to refuse.
	send("PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
	if u := send("POST", "/Users", `{"userName":"`+n+`","active":false}`, 200); u["active"] != false {
		t.Errorf("inactive account: %v", u)
	}
}
