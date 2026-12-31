//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestEndsBuffer(t *testing.T) {
	var b endsBuffer
	b.Write([]byte("first line\n"))
	if string(b.Bytes()) != "first line\n" {
		t.Errorf("got %q", b.Bytes())
	}
	chunk := []byte(strings.Repeat("x", 9999) + "\n")
	for range 3000 {
		if n, err := b.Write(chunk); n != len(chunk) || err != nil {
			t.Fatal(n, err)
		}
	}
	b.Write([]byte("last line"))
	got := string(b.Bytes())
	if !strings.HasPrefix(got, "first line\n") || !strings.HasSuffix(got, "last line") || !strings.Contains(got, "bytes left out") {
		t.Errorf("an end is missing: %.40q … %q", got, got[len(got)-40:])
	}
	if len(got) > 4*maxCommandOutput || cap(b.tail) > 6*maxCommandOutput {
		t.Errorf("kept %d bytes, of %d in memory", len(got), cap(b.tail))
	}
	// Up to the limit nothing is lost, however it is written.
	b = endsBuffer{}
	all := strings.Repeat("0123456789abcdef", 2*maxCommandOutput/16)
	for rest := all; rest != ""; {
		n := min(len(rest), 70001)
		b.Write([]byte(rest[:n]))
		rest = rest[n:]
	}
	if string(b.Bytes()) != all {
		t.Error("output within the limit was changed")
	}
}

// One fix that prints a lot must not cost a policy all its results: they are
// one message, and the broker takes 8 MB.
func TestEnforceOutputFitsTheReply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "never")
	fix := "echo begin; head -c 9000000 /dev/zero | tr '\\0' x; echo; echo end"
	res := enforceSetting(context.Background(), proto.EnforceSetting{ID: "s1", Rules: []string{"f:" + path}, Enforce: true,
		RemediateLinux: fix, RemediateDarwin: fix})
	raw, err := json.Marshal(proto.AgentCommandResult{OK: true, Enforced: []proto.EnforceResult{res}})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 8000 {
		t.Errorf("the reply has %d bytes", len(raw))
	}
	if res.State != "failed" || !strings.HasPrefix(res.Output, "begin") || !strings.HasSuffix(strings.TrimSpace(res.Output), "end") || len(res.Output) > 4000 {
		t.Errorf("%s with %d bytes of output", res.State, len(res.Output))
	}
}
