package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A note joins the chain of custody under its author's name, whether or not
// the file is still there.
func TestEvidenceNotes(t *testing.T) {
	s := openIntegrityTestServer(t)
	s.syslog = &syslogSink{}
	s.routes()
	ctx := context.Background()
	id := "ev-" + strings.TrimPrefix(idgen.New("x-"), "x-")
	if !evidenceIDRe.MatchString(id) {
		t.Fatalf("%q is not an evidence ID", id)
	}
	if err := s.store.CreateEvidence(ctx, store.Evidence{ID: id, AgentID: idgen.New("agt-"), Hostname: "web-01", Kind: "files", Reason: "INC-1", RequestedBy: "alice"}, ""); err != nil {
		t.Fatal(err)
	}
	const route = "POST /api/evidence/{id}/notes"
	add := func(body string) (int, string) {
		rec := serveGated(s, route, "POST", "/api/evidence/"+id+"/notes", body, &store.User{ID: "usr-1", Username: "root", IsAdmin: true, Active: true}, map[string]string{"id": id})
		return rec.Code, rec.Body.String()
	}
	if code, body := add(`{"note": "  handed to the network team  "}`); code != http.StatusNoContent {
		t.Fatalf("%d %s", code, body)
	}
	for _, bad := range []string{`{"note": "  "}`, `{"note": "a\u0000b"}`, `{"note": "` + strings.Repeat("é", evidenceNoteMax+1) + `"}`, `x`} {
		if code, _ := add(bad); code != http.StatusBadRequest {
			t.Errorf("%.30s answered %d", bad, code)
		}
	}
	custody, err := s.store.ListEvidenceEvents(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(custody) != 2 || custody[1].Event != "note" || custody[1].Actor != "root" || custody[1].Detail != "handed to the network team" {
		t.Errorf("custody: %+v", custody)
	}
}
