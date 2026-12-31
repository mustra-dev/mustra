package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// managedCert is a certificate on an endpoint that refuses every command, so
// that a renewal that is tried ends as "failed" with the endpoint's answer.
func (f *softwareRolloutFixture) managedCert(state, approval string, expires time.Duration, attempt time.Duration) string {
	f.t.Helper()
	id := idgen.New("mc-")
	if err := f.st.SaveManagedCert(context.Background(), store.ManagedCert{ID: id, AgentID: f.ids[0], Name: id, Names: []string{"web.example.com"},
		CertPath: "/etc/ssl/" + id + ".crt", CA: "private", RenewDays: 30, Approval: approval, Enabled: true}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteManagedCert(context.Background(), id) })
	f.exec(`UPDATE managed_certs SET state=$2, expires_at=$3, last_attempt_at=$4 WHERE id=$1`, id, state, time.Now().Add(expires), time.Now().Add(-attempt))
	return id
}

func (f *softwareRolloutFixture) certState(id string) store.ManagedCert {
	f.t.Helper()
	mc, err := f.st.GetManagedCert(context.Background(), id)
	if err != nil || mc == nil {
		f.t.Fatal(mc, err)
	}
	return *mc
}

// tried waits for the renewal the scheduler starts in the background.
func (f *softwareRolloutFixture) tried(id string) bool {
	f.t.Helper()
	for range 40 {
		if mc := f.certState(id); mc.State == "failed" && strings.Contains(mc.LastDetail, "on the endpoint") {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func TestCertificateRenewalIsNotStuck(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mu.Lock()
	f.broker.fail[f.ids[0]] = true
	f.broker.mu.Unlock()
	s := f.server()
	const day = 24 * time.Hour
	lost := f.managedCert("renewing", "auto", 10*day, 2*time.Hour)
	lostFirst := f.managedCert("renewing", "auto", 300*day, 2*time.Hour)
	running := f.managedCert("renewing", "auto", 10*day, time.Minute)
	nowAuto := f.managedCert("awaiting_approval", "auto", 10*day, 2*time.Hour)
	waiting := f.managedCert("awaiting_approval", "approve", 10*day, 2*time.Hour)
	notDue := f.managedCert("awaiting_approval", "approve", 300*day, 2*time.Hour)
	s.checkManagedCerts(context.Background())
	if !f.tried(lost) {
		t.Errorf("a renewal cut off by a server restart is not tried again: %+v", f.certState(lost))
	}
	if !f.tried(nowAuto) {
		t.Errorf("a certificate that no longer needs approval still waits for it: %+v", f.certState(nowAuto))
	}
	for id, want := range map[string]string{lostFirst: "failed", running: "renewing", waiting: "awaiting_approval", notDue: "idle"} {
		if got := f.certState(id); got.State != want {
			t.Errorf("state %q (%s), want %q", got.State, got.LastDetail, want)
		}
	}
}

// The browser going away ends the request's context, not the renewal.
func TestCertificateRenewalOutlivesTheRequest(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mu.Lock()
	f.broker.fail[f.ids[0]] = true
	f.broker.mu.Unlock()
	s := f.server()
	id := f.managedCert("idle", "auto", 10*24*time.Hour, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.renewManagedCert(ctx, id, "test"); err == nil || !strings.Contains(err.Error(), "on the endpoint") {
		t.Errorf("the renewal ended with %v, want the endpoint's answer", err)
	}
	if mc := f.certState(id); mc.State != "failed" {
		t.Errorf("the outcome was not recorded: %+v", mc)
	}
}

// An endpoint that is off goes on reporting the days left of its last scan.
func TestCertificateDaysLeftCountDown(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	now := time.Now().UTC()
	fp := idgen.New("fp-")
	cert := func(name string, expires time.Duration, reported int) proto.CertificateInfo {
		return proto.CertificateInfo{Fingerprint: fp + name, Subject: name, Path: "/etc/ssl/" + name, NotAfter: now.Add(expires).Format(time.RFC3339), DaysLeft: reported}
	}
	raw, _ := json.Marshal([]proto.CertificateInfo{
		cert("expired", -5*24*time.Hour, 20), cert("soon", 84*time.Hour, 60), cert("clock ahead", 1000*time.Hour, -1),
	})
	if err := f.st.UpsertSensorData(context.Background(), f.ids[0], string(proto.SensorCertificates), now.Add(-60*24*time.Hour), raw); err != nil {
		t.Fatal(err)
	}
	rows, err := s.certificateRows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		if strings.HasPrefix(r.Fingerprint, fp) {
			got[r.Subject] = r.Status
		}
	}
	if got["expired"] != "expired" || got["soon"] != "critical" || got["clock ahead"] != "expired" {
		t.Errorf("statuses are %v", got)
	}
}

// A certificate that does not live as long as "renew this many days before
// expiry" was due again the moment it was issued: every hour a new one, and a
// reload of the service.
func TestCertificateIsNotDueWhenJustIssued(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mu.Lock()
	f.broker.fail[f.ids[0]] = true
	f.broker.mu.Unlock()
	s := f.server()
	const day = 24 * time.Hour
	cert := func(approval string, renewDays int, age, left time.Duration) string {
		id := f.managedCert("idle", approval, left, age)
		f.exec(`UPDATE managed_certs SET renew_days=$2, last_renewed_at=$3 WHERE id=$1`, id, renewDays, time.Now().Add(-age))
		return id
	}
	fresh := cert("auto", 90, time.Hour, 90*day-time.Hour)
	approve := cert("approve", 90, time.Hour, 90*day-time.Hour)
	short := cert("auto", 30, day, 6*day)
	old := cert("auto", 90, 31*day, 59*day)
	usual := cert("auto", 30, 61*day, 29*day)
	never := f.managedCert("idle", "auto", 10*day, time.Hour)
	s.checkManagedCerts(context.Background())
	for name, id := range map[string]string{"a third into its life": old, "inside its days": usual, "not issued by Mustra yet": never} {
		if !f.tried(id) {
			t.Errorf("%s: not renewed: %+v", name, f.certState(id))
		}
	}
	for name, id := range map[string]string{"90 days": fresh, "approval": approve, "seven days": short} {
		if mc := f.certState(id); mc.State != "idle" {
			t.Errorf("%s: just issued, and due again: %s (%s)", name, mc.State, mc.LastDetail)
		}
	}
}

// What a thrown-away machine last reported is no certificate to renew. A
// laptop that is off for a while still has its own.
func TestRetiredEndpointsCertificates(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mu.Lock()
	f.broker.fail[f.ids[0]] = true
	f.broker.mu.Unlock()
	s := f.server()
	ctx := context.Background()
	const day = 24 * time.Hour
	id := f.managedCert("idle", "auto", 10*day, day)
	fp := idgen.New("fp-")
	raw, _ := json.Marshal([]proto.CertificateInfo{{Fingerprint: fp, Subject: "old.example", Path: "/etc/ssl/old.crt",
		NotAfter: time.Now().Add(5 * day).UTC().Format(time.RFC3339), DaysLeft: 5}})
	if err := f.st.UpsertSensorData(ctx, f.ids[0], string(proto.SensorCertificates), time.Now(), raw); err != nil {
		t.Fatal(err)
	}
	seen := func() (listed, alert, managedAlert, coverage bool) {
		t.Helper()
		rows, err := s.certificateRows(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			listed = listed || r.Fingerprint == fp
		}
		for _, it := range s.expiringItems(ctx, map[string]bool{"fleet": true, "managed": true}) {
			alert = alert || it.Key == "fp:"+fp
			managedAlert = managedAlert || it.Key == "mc:"+id
		}
		w := httptest.NewRecorder()
		s.handleCertificateCoverage(w, httptest.NewRequest("GET", "/api/certificates/coverage", nil))
		return listed, alert, managedAlert, strings.Contains(w.Body.String(), `"`+f.ids[0]+`"`)
	}
	for _, c := range []struct {
		name, retire string
		want         bool
	}{
		{"by hand", `managed=false, retired_at=now(), retired_reason='replaced'`, false},
		{"quiet for two months", `managed=false, retired_at=now()-interval '60 days', retired_reason='offline'`, false},
		{"off since yesterday", `managed=false, retired_at=now()-interval '1 day', retired_reason='offline'`, true},
		{"back again", `managed=true, retired_at=NULL, retired_reason=''`, true},
	} {
		f.exec(`UPDATE agents SET `+c.retire+` WHERE agent_id=$1`, f.ids[0])
		if a, b, m, v := seen(); a != c.want || b != c.want || m != c.want || v != c.want {
			t.Errorf("%s: listed %v, alert %v, managed alert %v, coverage %v; want all %v", c.name, a, b, m, v, c.want)
		}
		if !c.want {
			s.checkManagedCerts(ctx)
			time.Sleep(100 * time.Millisecond)
			if mc := f.certState(id); mc.State != "idle" {
				t.Errorf("%s: a renewal was tried: %+v", c.name, mc)
			}
		}
	}
}
