package server

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

// However the identity provider deactivates an account, its sessions end and
// do not come back with it.
func TestSCIMDeactivationEndsSessions(t *testing.T) {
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
	name := idgen.New("eve-")
	u, err := st.CreateSCIMUser(ctx, idgen.New("usr-"), "", name, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), u.ID) })
	send := func(method, path, body string) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
	}
	for _, off := range []struct{ name, method, body string }{
		{"PUT", "PUT", `{"userName":"` + name + `","active":false}`},
		{"PATCH", "PATCH", `{"Operations":[{"op":"replace","path":"active","value":false}]}`},
		{"already inactive", "", ""},
	} {
		session := idgen.New("s-")
		if _, err := st.CreateSession(ctx, session, u.ID, time.Hour); err != nil {
			t.Fatal(err)
		}
		if off.method == "" {
			if _, err := st.SetUserActive(ctx, u.ID, false); err != nil {
				t.Fatal(err)
			}
		} else {
			send(off.method, "/Users/"+u.ID, off.body)
		}
		send("POST", "/Users", `{"userName":"`+name+`","active":true}`)
		if got, err := st.GetSessionUser(ctx, session, time.Hour); err != nil || got != nil {
			t.Errorf("%s: the old session works again: %v %v", off.name, got, err)
		}
	}
}
