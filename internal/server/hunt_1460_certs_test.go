package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

const testStoreCerts = `Cert:\LocalMachine\My`

func (f *softwareRolloutFixture) reportCerts(certs ...proto.CertificateInfo) {
	f.t.Helper()
	raw, err := json.Marshal(certs)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.UpsertSensorData(context.Background(), f.ids[0], string(proto.SensorCertificates), time.Now(), raw); err != nil {
		f.t.Fatal(err)
	}
}

func testCertInfo(path, fingerprint string, notBefore, notAfter time.Duration) proto.CertificateInfo {
	now := time.Now().UTC()
	return proto.CertificateInfo{Path: path, Subject: "web.example.com", DNSNames: []string{"web.example.com"}, Fingerprint: fingerprint,
		SerialNumber: fingerprint, NotBefore: now.Add(notBefore).Format(time.RFC3339), NotAfter: now.Add(notAfter).Format(time.RFC3339)}
}

func (f *softwareRolloutFixture) storeCert() store.ManagedCert {
	f.t.Helper()
	id := f.managedCert("idle", "auto", 80*24*time.Hour, time.Hour)
	f.exec(`UPDATE managed_certs SET cert_path=$2 WHERE id=$1`, id, testStoreCerts)
	return f.certState(id)
}

// A managed certificate in the Windows store was announced as a managed one
// and again as one nobody manages.
func TestStoreCertificateIsAnnouncedOnce(t *testing.T) {
	const day = 24 * time.Hour
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	mc := f.storeCert()
	ours, foreign := idgen.New("aa"), idgen.New("bb")
	other := testCertInfo(testStoreCerts+`\BB`, foreign, -10*day, 5*day)
	other.Subject, other.DNSNames = "other.example.com", []string{"other.example.com"}
	f.reportCerts(testCertInfo(testStoreCerts+`\AA`, ours, -10*day, 80*day), other)
	var managed, asFleet, others int
	for _, it := range s.expiringItems(context.Background(), map[string]bool{"managed": true, "fleet": true}) {
		switch it.Key {
		case "mc:" + mc.ID:
			managed++
		case "fp:" + ours:
			asFleet++
		case "fp:" + foreign:
			others++
		}
	}
	if managed != 1 || asFleet != 0 || others != 1 {
		t.Errorf("announced %d time(s) as managed and %d as found, the other certificate %d; want 1, 0, 1", managed, asFleet, others)
	}
}

// An older certificate of the same name in the Windows store, from before
// Mustra, was taken for a renewal and the one in use marked as replaced.
func TestAnOlderStoreCertificateReplacesNothing(t *testing.T) {
	const day = 24 * time.Hour
	ctx := context.Background()
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	mc := f.storeCert()
	record := func(fingerprint string, notBefore, notAfter time.Duration) {
		t.Helper()
		nb, na := time.Now().Add(notBefore), time.Now().Add(notAfter)
		if err := f.st.RecordCertIssuance(ctx, store.CertIssuance{ID: idgen.New("ci-"), ManagedCertID: mc.ID, AgentID: mc.AgentID, Name: mc.Name,
			Names: mc.Names, CertPath: mc.CertPath, CA: "private", Serial: fingerprint, Fingerprint: fingerprint, NotBefore: &nb, NotAfter: &na, Source: "issued"}); err != nil {
			t.Fatal(err)
		}
	}
	current := func() (fps []string) {
		t.Helper()
		list, err := f.st.ListCertIssuances(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range list {
			if c.ManagedCertID == mc.ID && c.SupersededAt == nil {
				fps = append(fps, c.Fingerprint)
			}
		}
		return fps
	}
	known := func() map[string]map[string]bool {
		list, _ := f.st.ListCertIssuances(ctx)
		out := map[string]map[string]bool{mc.ID: {}}
		for _, c := range list {
			if c.ManagedCertID == mc.ID {
				out[mc.ID][c.Fingerprint] = true
			}
		}
		return out
	}
	issued, old, newer := idgen.New("aa"), idgen.New("bb"), idgen.New("cc")
	record(issued, -day, 80*day)
	f.reportCerts(testCertInfo(testStoreCerts+`\BB`, old, -300*day, 60*day), testCertInfo(testStoreCerts+`\AA`, issued, -day, 80*day))
	s.adoptInstalledCerts(ctx, []store.ManagedCert{mc}, known())
	if got := current(); len(got) != 1 || got[0] != issued {
		t.Errorf("current is %v, want the issued %s", got, issued)
	}
	// One that somebody installed since is the current one.
	f.reportCerts(testCertInfo(testStoreCerts+`\BB`, old, -300*day, 60*day), testCertInfo(testStoreCerts+`\AA`, issued, -day, 80*day),
		testCertInfo(testStoreCerts+`\CC`, newer, -time.Hour, 90*day))
	s.adoptInstalledCerts(ctx, []store.ManagedCert{mc}, known())
	if got := current(); len(got) != 1 || got[0] != newer {
		t.Errorf("current is %v, want the newer %s", got, newer)
	}
}

// A certificate kept in /etc/ssl/certs and served to clients was filed with
// the roots the system trusts: not counted, and its expiry never announced.
func TestAServedCertificateIsNotTheTrustStore(t *testing.T) {
	const day = 24 * time.Hour
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	served, root := idgen.New("aa"), idgen.New("bb")
	file := testCertInfo("/etc/ssl/certs/web.pem", served, -10*day, 5*day)
	file.TrustStore = true
	bundled := testCertInfo("/etc/ssl/certs/root.pem", root, -10*day, 5*day)
	bundled.TrustStore = true
	f.reportCerts(file, testCertInfo("tls://127.0.0.1:443", served, -10*day, 5*day), bundled)
	rows, err := s.certificateRows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range rows {
		if c.Fingerprint == served || c.Fingerprint == root {
			seen++
			if c.TrustStore != (c.Fingerprint == root) {
				t.Errorf("%v: trust store %v", c.Locations, c.TrustStore)
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d of 2 certificates listed", seen)
	}
}
