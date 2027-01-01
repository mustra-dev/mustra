package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// appCred is a credential at a provider that is api, pushed to an endpoint
// when its mode is push.
func (f *softwareRolloutFixture) appCred(s *Server, kind, credType, mode string, api http.Handler) string {
	f.t.Helper()
	ctx := context.Background()
	srv := httptest.NewServer(api)
	f.t.Cleanup(srv.Close)
	conn, id := idgen.New("acc-"), idgen.New("acr-")
	sealed, err := sealWith(s.vault, connAAD(conn), "token")
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.SaveAppCredConnection(ctx, store.AppCredConnection{ID: conn, Kind: kind, Name: conn, Config: map[string]string{"url": srv.URL}, Secret: sealed}); err != nil {
		f.t.Fatal(err)
	}
	soon := time.Now().Add(24 * time.Hour)
	if err := f.st.SaveAppCredential(ctx, store.AppCredential{ID: id, ConnectionID: conn, Kind: kind, AppID: "a1", AppName: id, CredType: credType,
		ExternalID: "old", ExpiresAt: &soon, RenewDays: 30, GraceDays: 7, Mode: mode, PushAgentID: f.ids[0], PushPath: "/etc/app.secret"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		_ = f.st.DeleteAppCredential(ctx, id)
		_ = f.st.DeleteAppCredConnection(ctx, conn)
	})
	return id
}

func (f *softwareRolloutFixture) appCredNow(id string) store.AppCredential {
	f.t.Helper()
	c, err := f.st.GetAppCredential(context.Background(), id)
	if err != nil || c == nil {
		f.t.Fatal(c, err)
	}
	return *c
}

func newOkta() *fakeAPI {
	return &fakeAPI{routes: map[string]string{
		"POST /api/v1/apps/a1/credentials/secrets":                          `{"id":"new","client_secret":"S2"}`,
		"POST /api/v1/apps/a1/credentials/secrets/new/lifecycle/deactivate": `{}`,
		"DELETE /api/v1/apps/a1/credentials/secrets/new":                    ``,
	}}
}

// The browser going away ends the request's context. The provider has the new
// secret by then, and only this server knows it.
func TestAppCredRenewalOutlivesTheRequest(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	okta := newOkta()
	ctx, cancel := context.WithCancel(context.Background())
	id := f.appCred(s, "okta", "client_secret", "download", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		okta.ServeHTTP(w, r)
	}))
	if err := s.rotateAppCred(ctx, id, "test"); err != nil {
		t.Fatal(err)
	}
	if c := f.appCredNow(id); c.State != "idle" || c.ExternalID != "new" || c.Material == "" {
		t.Errorf("the new secret was not recorded: %s, %s (%s)", c.State, c.ExternalID, c.LastDetail)
	}
}

// A renewal that a server restart cut off stayed "rotating", which the
// schedule leaves alone: the credential was never renewed again.
func TestInterruptedAppCredRenewalIsTriedAgain(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	lost := f.appCred(s, "okta", "client_secret", "download", newOkta())
	older := f.appCred(s, "okta", "client_secret", "download", newOkta()) // from before the time was noted
	running := f.appCred(s, "okta", "client_secret", "download", newOkta())
	reminder := f.appCred(s, "okta", "client_secret", "remind", newOkta())
	f.exec(`UPDATE app_credentials SET state='rotating', notified_at=now()-interval '2 hours' WHERE id = ANY($1)`, []string{lost, reminder})
	f.exec(`UPDATE app_credentials SET state='rotating', notified_at=NULL WHERE id = $1`, older)
	f.exec(`UPDATE app_credentials SET state='rotating', notified_at=now() WHERE id = $1`, running)
	s.checkAppCreds(context.Background())
	for _, id := range []string{lost, older} {
		for i := 0; f.appCredNow(id).ExternalID != "new"; i++ {
			if i == 100 {
				t.Fatalf("not renewed: %+v", f.appCredNow(id))
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if c := f.appCredNow(reminder); c.State != "failed" || !strings.Contains(c.LastDetail, "Interrupted") {
		t.Errorf("a renewal asked for by hand ends as %q (%s)", c.State, c.LastDetail)
	}
	if c := f.appCredNow(running); c.State != "rotating" {
		t.Errorf("a renewal that is running is %q", c.State)
	}
	if err := s.rotateAppCred(context.Background(), running, "test"); !errors.Is(err, errAppCredRotating) {
		t.Errorf("a second renewal at the same time: %v", err)
	}
}
