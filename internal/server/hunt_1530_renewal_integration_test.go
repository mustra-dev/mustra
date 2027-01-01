package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (f *softwareRolloutFixture) online(on bool) {
	f.t.Helper()
	if on {
		f.exec(`UPDATE agents SET last_heartbeat=now() WHERE agent_id=$1`, f.ids[0])
		return
	}
	f.exec(`UPDATE agents SET last_heartbeat=now()-interval '3 hours' WHERE agent_id=$1`, f.ids[0])
}

func TestRenewalWaitsForTheEndpointOnly(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mu.Lock()
	f.broker.fail[f.ids[0]] = true
	f.broker.mu.Unlock()
	s := f.server()
	ctx := context.Background()
	const day = 24 * time.Hour
	due := f.managedCert("idle", "auto", 10*day, day)
	approved := f.managedCert("awaiting_approval", "approve", 10*day, day)
	edited := f.managedCert("awaiting_approval", "approve", 10*day, day)
	early := f.managedCert("idle", "approve", 300*day, day)
	refused := f.managedCert("failed", "auto", 10*day, time.Hour)
	f.online(false)
	s.checkManagedCerts(ctx)
	for i := 0; f.certState(due).State != "failed"; i++ {
		if i == 100 {
			t.Fatalf("%+v", f.certState(due))
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, id := range []string{approved, edited, early} {
		if err := s.renewManagedCert(ctx, id, "ann"); err == nil || !strings.Contains(err.Error(), "offline") {
			t.Errorf("renewing on an endpoint that is off: %v", err)
		}
	}
	mc := f.certState(edited)
	mc.Names = []string{"other.example.com"}
	if err := f.st.SaveManagedCert(ctx, mc); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE managed_certs SET expires_at=now()+interval '10 days' WHERE id=$1`, early)
	first := f.certState(due).LastAttemptAt
	f.exec(`UPDATE managed_certs SET last_attempt_at=last_attempt_at-interval '13 hours' WHERE id=$1`, due)
	s.checkManagedCerts(ctx)
	time.Sleep(200 * time.Millisecond)
	if now := f.certState(due).LastAttemptAt; !now.Before(*first) {
		t.Error("tried, and announced as failed, again while the endpoint is still off")
	}
	f.online(true)
	s.checkManagedCerts(ctx)
	for name, id := range map[string]string{"due": due, "approved": approved} {
		if !f.tried(id) {
			t.Errorf("%s: not renewed when the endpoint is back: %+v", name, f.certState(id))
		}
	}
	// An approval is for the certificate as it was, when it was due.
	for name, id := range map[string]string{"changed since": edited, "was not due": early} {
		if mc := f.certState(id); mc.State == "renewing" || strings.Contains(mc.LastDetail, "on the endpoint") {
			t.Errorf("%s: renewed without approval: %+v", name, mc)
		}
	}
	if mc := f.certState(refused); mc.LastDetail != "" {
		t.Errorf("a renewal that failed for another reason was tried within twelve hours: %+v", mc)
	}
}

func TestAppCredPushWaitsForTheEndpointOnly(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	id := f.appCred(s, "okta", "client_secret", "push", http.Handler(newOkta()))
	f.online(false)
	s.checkAppCreds(ctx)
	for i := 0; f.appCredNow(id).State != "failed"; i++ {
		if i == 100 {
			t.Fatalf("%+v", f.appCredNow(id))
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.online(true)
	s.checkAppCreds(ctx)
	for i := 0; f.appCredNow(id).ExternalID != "new"; i++ {
		if i == 100 {
			t.Fatalf("not renewed when the endpoint is back: %+v", f.appCredNow(id))
		}
		time.Sleep(20 * time.Millisecond)
	}
}
