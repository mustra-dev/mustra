package server

import (
	"context"
	"slices"
	"testing"
)

func TestEveryReplacedAppCredIsRemoved(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	okta := newOkta()
	okta.routes["POST /api/v1/apps/a1/credentials/secrets/old/lifecycle/deactivate"] = `{}`
	okta.routes["DELETE /api/v1/apps/a1/credentials/secrets/old"] = ``
	okta.routes["POST /api/v1/apps/a1/credentials/secrets/newer/lifecycle/deactivate"] = `{}`
	okta.routes["DELETE /api/v1/apps/a1/credentials/secrets/newer"] = ``
	id := f.appCred(s, "okta", "client_secret", "download", okta)
	if err := s.rotateAppCred(ctx, id, "test"); err != nil {
		t.Fatal(err)
	}
	okta.routes["POST /api/v1/apps/a1/credentials/secrets"] = `{"id":"newer","client_secret":"S3"}`
	if err := s.rotateAppCred(ctx, id, "test"); err != nil {
		t.Fatal(err)
	}
	removed := func(which string) bool {
		return slices.Contains(okta.seen, "DELETE /api/v1/apps/a1/credentials/secrets/"+which)
	}
	s.checkAppCreds(ctx)
	if removed("old") || removed("new") {
		t.Errorf("removed during the grace period: %q", okta.seen)
	}
	f.exec(`UPDATE app_credentials SET expires_at=now()+interval '300 days', retire_after=now()+interval '1 day',
  also_retire=(SELECT jsonb_agg(jsonb_set(x, '{after}', to_jsonb(now()-interval '1 minute'))) FROM jsonb_array_elements(also_retire) x) WHERE id=$1`, id)
	s.checkAppCreds(ctx)
	if !removed("old") || removed("new") {
		t.Errorf("only the oldest is past its grace period: %q", okta.seen)
	}
	f.exec(`UPDATE app_credentials SET retire_after=now()-interval '1 minute' WHERE id=$1`, id)
	s.checkAppCreds(ctx)
	if c := f.appCredNow(id); !removed("new") || removed("newer") || c.PreviousExternalID != "" || len(c.AlsoRetire) != 0 {
		t.Errorf("left at the provider: %+v %q", c, okta.seen)
	}
}
