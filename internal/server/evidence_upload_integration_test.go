package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An emptied log is evidence. It uploads without a chunk, and a stored file
// that has changed size since is reported like one with other bytes.
func TestEvidenceEmptyFileAndChangedFile(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	t.Setenv("MUSTRA_EVIDENCE_DIR", t.TempDir())
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	collect := func(content string) *store.Evidence {
		t.Helper()
		rec := serveGated(f.s, "POST /api/evidence/bulk", "POST", "/api/evidence/bulk",
			`{"agent_ids":["`+f.oldID+`"],"collect":{"kind":"files","paths":["/var/log/auth.log"],"reason":"INC-2"}}`, admin, nil)
		var out collectEvidenceBulkResponse
		if json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Started != 1 {
			t.Fatalf("collect: %d %s", rec.Code, rec.Body)
		}
		var job *proto.EvidenceJob
		f.broker.mu.Lock()
		for _, cmd := range f.broker.sent[f.oldID] {
			if cmd.Evidence != nil && cmd.Evidence.ID == out.Results[0].EvidenceID {
				job = cmd.Evidence
			}
		}
		f.broker.mu.Unlock()
		if job == nil {
			t.Fatal("no job was sent")
		}
		sum := sha256.Sum256([]byte(content))
		ops := []proto.EvidenceUpload{{Op: "begin", Name: "auth.log", Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:]), Manifest: &proto.EvidenceManifest{Format: "raw"}}}
		if content != "" {
			ops = append(ops, proto.EvidenceUpload{Op: "chunk", Data: []byte(content)})
		}
		for _, up := range append(ops, proto.EvidenceUpload{Op: "finish"}) {
			up.ID, up.Token = job.ID, job.Token
			b, _ := json.Marshal(up)
			if reply := f.s.handleEvidenceUpload(ctx, f.oldID, b); !reply.OK {
				t.Fatalf("%s of %d bytes: %+v", up.Op, len(content), reply)
			}
		}
		ev, err := f.st.GetEvidence(ctx, job.ID)
		if err != nil || ev.State != store.EvidenceUploaded || ev.SHA256Server != hex.EncodeToString(sum[:]) {
			t.Fatalf("%+v %v", ev, err)
		}
		return ev
	}
	download := func(ev *store.Evidence) (string, bool) {
		t.Helper()
		rec := serveGated(f.s, "GET /api/evidence/{id}/download", "GET", "/api/evidence/"+ev.ID+"/download", "", admin, map[string]string{"id": ev.ID})
		if rec.Code != http.StatusOK {
			t.Fatalf("download: %d %s", rec.Code, rec.Body)
		}
		events, err := f.st.ListEvidenceEvents(ctx, ev.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.Event == "integrity_failure" {
				return rec.Body.String(), true
			}
		}
		return rec.Body.String(), false
	}
	if body, bad := download(collect("")); body != "" || bad {
		t.Errorf("an empty file: %q, failure %v", body, bad)
	}
	ev := collect("one\ntwo\n")
	if body, bad := download(ev); body != "one\ntwo\n" || bad {
		t.Errorf("a file as it was stored: %q, failure %v", body, bad)
	}
	for _, changed := range []string{"one\n", "one\ntwo\n" + strings.Repeat("x", 100)} {
		ev := collect("one\ntwo\n")
		if err := os.WriteFile(evidencePath(ev.ID), []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
		if body, bad := download(ev); body != changed || !bad {
			t.Errorf("a stored file of %d bytes instead of 8: failure recorded %v, sent %d bytes", len(changed), bad, len(body))
		}
	}
}
