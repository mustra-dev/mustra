package server

import (
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// One certificate, such as a wildcard, goes on several endpoints, and the
// record has each of them.
func TestAnUploadedCertificateOnTwoEndpointsIsRecordedTwice(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := t.Context()
	serial, fp := idgen.New(""), idgen.New("fp")
	record := func(managed, agent, ca, serial, fp string) string {
		t.Helper()
		id, na := idgen.New("ci-"), time.Now().Add(90*24*time.Hour)
		if err := f.st.RecordCertIssuance(ctx, store.CertIssuance{ID: id, ManagedCertID: managed, AgentID: agent, Name: managed, Names: []string{"*.example.com"},
			CA: ca, Serial: serial, Fingerprint: fp, NotAfter: &na, Source: "issued"}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// The records of a managed certificate, and how many are in use.
	of := func(managed string) (all, current, revoked int) {
		t.Helper()
		list, err := f.st.ListCertIssuances(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range list {
			if c.ManagedCertID == managed {
				all++
				if c.SupersededAt == nil {
					current++
				}
				if c.RevokedAt != nil {
					revoked++
				}
			}
		}
		return
	}
	one, two := idgen.New("mc-"), idgen.New("mc-")
	record(one, f.ids[0], "upload", serial, fp)
	record(two, f.ids[1], "upload", serial, fp)
	for _, mc := range []string{one, two} {
		if all, current, _ := of(mc); all != 1 || current != 1 {
			t.Errorf("%s: %d recorded, %d in use; want one", mc, all, current)
		}
	}
	// Uploaded again after another one, it is the one in use again.
	record(one, f.ids[0], "upload", serial+"b", fp+"b")
	record(one, f.ids[0], "upload", serial, fp)
	if all, current, _ := of(one); all != 2 || current != 1 {
		t.Errorf("uploaded again: %d recorded, %d in use; want 2 and 1", all, current)
	}
	// One of Mustra's own CA is revoked wherever it is.
	id := record(one, f.ids[0], "private", serial+"c", fp+"c")
	record(two, f.ids[1], "private", serial+"c", fp+"c")
	if ok, err := f.st.MarkCertRevoked(ctx, id, "alice", "superseded", ""); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, _, revoked := of(two); revoked != 1 {
		t.Error("the same certificate still counts as good on the other endpoint")
	}
	if _, _, revoked := of(one); revoked != 1 {
		t.Error("revoking one certificate revoked others")
	}
	list, err := f.st.RevokedPrivateSerials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range list {
		if c.Serial == serial+"c" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the revocation list has it %d times", n)
	}
}
