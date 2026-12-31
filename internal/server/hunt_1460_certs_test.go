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
