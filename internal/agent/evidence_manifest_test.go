package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Evidence of very many files has a manifest over what the broker takes in one
// message. The upload could then never begin.
func TestUploadWithAHugeManifestBegins(t *testing.T) {
	nc, err := gonats.Connect(natsServerForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	a := &Agent{cfg: Config{DataDir: filepath.Join(t.TempDir(), "agent.db")}, logger: slog.New(slog.DiscardHandler), agentID: "agt-0123456789abcdef", nc: nc}
	var got proto.EvidenceUpload
	if _, err := nc.Subscribe(bnats.Evidence(a.agentID), func(m *gonats.Msg) {
		_ = json.Unmarshal(m.Data, &got)
		b, _ := json.Marshal(proto.EvidenceUploadReply{Abort: true, Error: "far enough"})
		_ = m.Respond(b)
	}); err != nil {
		t.Fatal(err)
	}
	man := &proto.EvidenceManifest{Format: "zip", Notes: []string{"one"}}
	for i := range 20000 {
		man.Files = append(man.Files, proto.EvidenceFileEntry{Path: fmt.Sprintf("/srv/%d", i), SHA256: strings.Repeat("a", 64)})
	}
	st := &evidenceState{Job: proto.EvidenceJob{ID: "ev-0123456789", Token: strings.Repeat("t", 32)}, Staged: true, Name: "srv.zip", Size: 4, Manifest: man}
	if err := a.uploadOnce(t.Context(), st); err == nil || !strings.Contains(err.Error(), "far enough") {
		t.Fatalf("the server did not hear of it: %v", err)
	}
	m := got.Manifest
	if m == nil || len(m.Files) < 1000 || len(m.Files) == 20000 || len(m.Notes) != 2 || !strings.Contains(m.Notes[1], "of 20000 files") {
		t.Fatalf("manifest: %d files, notes %q", len(m.Files), m.Notes)
	}
	if len(man.Files) != 20000 || len(man.Notes) != 1 {
		t.Error("the staged manifest was changed")
	}
}

func TestFitManifest(t *testing.T) {
	small := &proto.EvidenceManifest{Format: "raw", Files: []proto.EvidenceFileEntry{{Path: "/x"}}}
	if fitManifest(small, 1<<20) != small || fitManifest(nil, 10) != nil {
		t.Error("one that fits was changed")
	}
	// Nothing left to cut: it ends all the same.
	if m := fitManifest(small, 1); len(m.Files) != 0 || len(small.Files) != 1 {
		t.Errorf("%+v", m)
	}
}
