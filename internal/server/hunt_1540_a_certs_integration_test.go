package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Two renewals at once install two certificates, and the key of one can end
// up beside the other.
func TestCertificateRenewalsExcludeEachOther(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mu.Lock()
	f.broker.fail[f.ids[0]] = true
	f.broker.mu.Unlock()
	s := f.server()
	ctx := context.Background()
	const day = 24 * time.Hour

	id := f.managedCert("idle", "auto", 10*day, day)
	var wg sync.WaitGroup
	claims := make(chan error, 12)
	for range cap(claims) {
		wg.Go(func() {
			_, err := s.claimManagedCert(ctx, id, "x", nil)
			claims <- err
		})
	}
	wg.Wait()
	close(claims)
	got := 0
	for err := range claims {
		if err == nil {
			got++
		} else if !errors.Is(err, errCertRenewing) {
			t.Error(err)
		}
	}
	if got != 1 {
		t.Errorf("%d renewals began at once", got)
	}

	// Each way to begin one is refused while it runs, and changes nothing,
	// also when the endpoint is offline by then.
	before := f.certState(id)
	f.online(false)
	if err := s.renewManagedCert(ctx, id, "ann"); !errors.Is(err, errCertRenewing) {
		t.Errorf("by hand: %v", err)
	}
	f.online(true)
	r := httptest.NewRequest("POST", "/api/certificates/managed/"+id+"/renew", nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	s.handleRenewManagedCert(w, asUser(r, &store.User{ID: "ann", Username: "ann", IsAdmin: true}))
	if w.Code != http.StatusConflict {
		t.Errorf("renew: %d %s", w.Code, w.Body)
	}
	if err := s.issueNow(ctx, id, "ann"); !errors.Is(err, errCertRenewing) {
		t.Errorf("issue now: %v", err)
	}
	s.checkManagedCerts(ctx)
	time.Sleep(200 * time.Millisecond)
	if after := f.certState(id); after.State != "renewing" || !after.LastAttemptAt.Equal(*before.LastAttemptAt) {
		t.Errorf("the running renewal was touched: %+v", after)
	}

	// The hourly check goes by what it read. A renewal that ended since is
	// not done again.
	done := f.managedCert("idle", "auto", 10*day, day)
	seen := f.certState(done)
	exp := time.Now().Add(180 * day)
	if err := f.st.SetManagedCertState(ctx, done, "idle", "renewed", true, &exp); err != nil {
		t.Fatal(err)
	}
	s.renewSeenCert(ctx, seen, "schedule")
	if mc := f.certState(done); mc.LastDetail != "renewed" {
		t.Errorf("renewed again right after: %+v", mc)
	}
	if asked, err := f.st.AskManagedCertApproval(ctx, seen, "due"); err != nil || asked {
		t.Errorf("asked for approval of a renewal that was done: %v %v", asked, err)
	}
}

func TestCertificateIsNotLockedAfterARestart(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mu.Lock()
	f.broker.fail[f.ids[0]] = true
	f.broker.mu.Unlock()
	const day = 24 * time.Hour
	id := f.managedCert("renewing", "auto", 10*day, time.Minute)
	s := f.server()
	s.startedAt = time.Now().Add(-time.Hour)
	if err := s.renewManagedCert(t.Context(), id, "ann"); !errors.Is(err, errCertRenewing) {
		t.Errorf("a minute into a renewal: %v", err)
	}
	s.startedAt = time.Now().Add(-10 * time.Second)
	if err := s.renewManagedCert(t.Context(), id, "ann"); err == nil || !strings.Contains(err.Error(), "on the endpoint") {
		t.Errorf("the server of that renewal is gone, and it still cannot be renewed: %v", err)
	}
}

// What one check sends, and that the next sends nothing.
func TestExpiryAlertsAreSentOnce(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	const day = 24 * time.Hour
	name := idgen.New("exp-")
	now := time.Now().UTC()
	var certs []proto.CertificateInfo
	for i, left := range []time.Duration{200 * day, 59 * day, 13 * day, 12 * time.Hour, -2 * day, -40 * day} {
		certs = append(certs, proto.CertificateInfo{Fingerprint: fmt.Sprint(name, i), Subject: fmt.Sprint(name, "-", i), Path: fmt.Sprint("/etc/ssl/", i), NotAfter: now.Add(left).Format(time.RFC3339)})
	}
	raw, _ := json.Marshal(certs)
	if err := f.st.UpsertSensorData(ctx, f.ids[0], string(proto.SensorCertificates), now, raw); err != nil {
		t.Fatal(err)
	}
	sent := func() map[string]string {
		rows, err := testPool(t).Query(ctx, `SELECT title, string_agg(threshold::text, ',' ORDER BY threshold DESC) FROM expiry_alerts WHERE title LIKE $1 GROUP BY title`, name+"%")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				t.Fatal(err)
			}
			out[strings.TrimPrefix(k, name)] = v
		}
		return out
	}
	notes := func() (n int) {
		if err := testPool(t).QueryRow(ctx, `SELECT count(*) FROM notifications WHERE title LIKE '%'||$1||'%'`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { s.checkExpiryAlerts(ctx) })
	}
	wg.Wait()
	want := map[string]string{"-1": "60", "-2": "60,30,14", "-3": "60,30,14,7,1", "-4": "60,30,14,7,1,0"}
	if got := sent(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("sent %v, want %v", got, want)
	}
	if n := notes(); n != 4 {
		t.Errorf("%d notifications for four certificates", n)
	}
}

// An integration's queue drops what comes after 1,000 events, and an expiry is
// announced once.
func TestExpiryAlertsWaitForTheIntegrations(t *testing.T) {
	s := &Server{}
	b := s.integrations()
	evs := make([]integrationEvent, expiryEventRoom)
	b.waiting.add("slow", evs...)
	began := time.Now()
	time.AfterFunc(150*time.Millisecond, func() { b.waiting.done("slow") })
	if !s.waitForEventRoom(t.Context(), time.Now().Add(5*time.Second)) || time.Since(began) < 100*time.Millisecond || b.waiting.most() >= expiryEventRoom {
		t.Error("did not wait for room")
	}
	b.waiting.add("slow", evs...)
	if !s.waitForEventRoom(t.Context(), time.Now().Add(50*time.Millisecond)) {
		t.Error("a destination that is down holds the alerts up for ever")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s.waitForEventRoom(ctx, time.Now().Add(time.Minute)) {
		t.Error("goes on although the server stops")
	}
}

// Endpoints share what they report alike, so a view may not change it.
func TestReportedCertificatesAreShared(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	fp := idgen.New("fp-")
	raw, _ := json.Marshal([]proto.CertificateInfo{{Fingerprint: fp, Subject: "root", Path: "/etc/ssl/certs/r.pem", TrustStore: true, IsCA: true, DaysLeft: 900,
		NotAfter: time.Now().Add(100 * time.Hour).UTC().Format(time.RFC3339)}})
	for _, id := range f.ids {
		if err := f.st.UpsertSensorData(ctx, id, string(proto.SensorCertificates), time.Now(), raw); err != nil {
			t.Fatal(err)
		}
	}
	// One that cannot be read leaves the others alone, and null is no certificate.
	if err := f.st.UpsertSensorData(ctx, f.ids[2], string(proto.SensorCertificates), time.Now(), []byte(`{"not":"a list"}`)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rows, err := s.certificateRows(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range rows {
			if r.Fingerprint == fp {
				found = true
				if r.Deployments != 2 || r.DaysLeft != 4 || !r.TrustStore {
					t.Errorf("%+v", r)
				}
			}
		}
		if !found {
			t.Error("not listed")
		}
	}
	by, err := s.reportedCertsByAgent(ctx)
	if err != nil || by[f.ids[0]].Value[0] != by[f.ids[1]].Value[0] || by[f.ids[0]].Value[0].DaysLeft != 900 {
		t.Error("not shared, or changed", err)
	}
}
