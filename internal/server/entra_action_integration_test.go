package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// With two Intune devices of an endpoint's name, a restart went to whichever
// the list ended with, which may be somebody else's computer.
func TestIntuneActionRefusesToGuess(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	name := "pc-" + f.ids[0] // its own audit rows, whatever ran before
	if err := f.st.ReplaceEntraDevices(ctx, []store.EntraDevice{
		{Key: "a", IntuneID: "intune-a", Name: name, AgentID: f.ids[0]}, {Key: "b", IntuneID: "intune-b", Name: name, AgentID: f.ids[0]}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.ReplaceEntraDevices(ctx, nil) })
	graph := connectFakeGraph(t, f, s)
	rec := serveGated(s, "POST /api/agents/{id}/intune/{action}", "POST", "/", "", who, map[string]string{"id": f.ids[0], "action": "restart"})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "2 devices") || len(*graph) != 0 || len(f.auditRows("intune.restart", name)) != 0 {
		t.Errorf("%d %s, asked Graph for %v", rec.Code, rec.Body, *graph)
	}
}

// connectFakeGraph connects the server to a Microsoft Graph that accepts everything,
// and returns the paths it is asked for.
func connectFakeGraph(t *testing.T, f *softwareRolloutFixture, s *Server) *[]string {
	t.Helper()
	ctx, graph := context.Background(), new([]string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			writeJSONResponse(w, map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		*graph = append(*graph, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	s.entraOverride = func(tenant, client, secret string) *graphClient {
		g := newGraphClient(tenant, client, secret)
		g.loginBase, g.graphBase = srv.URL, srv.URL
		return g
	}
	sealed, err := s.sealSetting(settingEntraSecret, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{settingEntraTenant: "t", settingEntraClient: "c", settingEntraSecret: sealed} {
		if err := f.st.SetSetting(ctx, k, v, "test"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.SetSetting(ctx, k, "", "test") })
	}
	return graph
}
