package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A mistyped ID must not read as an endpoint retired, or leave an audit entry
// about one.
func TestChangesToAnUnknownEndpointAreRefused(t *testing.T) {
	s, st, agent := threatRemediationFixture(t, "1.8.0")
	s.agentHub = newHub()
	s.live.setAgent(time.Nanosecond, 0, "") // offline, or it could not be retired
	attr := store.AssetAttribute{ID: idgen.New("attr-"), Name: "u" + strings.ReplaceAll(idgen.New(""), "-", "")[:12], Label: "Unit", Kind: "text"}
	if err := st.UpsertAssetAttribute(t.Context(), attr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteAssetAttribute(context.Background(), attr.ID) })
	admin := &store.User{ID: idgen.New("usr-"), Username: "admin", IsAdmin: true, Active: true}
	send := func(h http.HandlerFunc, method, id, body string) int {
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		h(w, r.WithContext(auth.WithUser(r.Context(), admin)))
		return w.Code
	}
	unknown := idgen.New("agt-")
	for _, c := range []struct {
		what, method, body string
		h                  http.HandlerFunc
	}{
		{"retire", http.MethodPost, `{"managed":false}`, s.handleSetAgentManaged},
		{"restore", http.MethodPost, `{"managed":true}`, s.handleSetAgentManaged},
		{"set an attribute", http.MethodPut, `{"` + attr.ID + `":"x"}`, s.handleAgentAttributes},
		{"clear an attribute", http.MethodPut, `{"` + attr.ID + `":""}`, s.handleAgentAttributes},
	} {
		if code := send(c.h, c.method, unknown, c.body); code != http.StatusNotFound {
			t.Errorf("%s of an unknown endpoint: %d, want 404", c.what, code)
		}
		if code := send(c.h, c.method, agent, c.body); code != http.StatusOK {
			t.Errorf("%s of an endpoint: %d, want 200", c.what, code)
		}
	}
}
