package agent

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Text is cut at a length in bytes, which can fall inside a character: the
// console then showed a replacement mark there.
func TestCutTextIsNotCutInsideACharacter(t *testing.T) {
	long := "x" + strings.Repeat("é", 2000)
	even := strings.Repeat("é", 2000)
	a := helpAgent(t)
	statusOf := func(msg string) string {
		a.publishPatchStatus(t.Context(), errors.New(msg))
		queued, err := a.store.PeekBatch(1)
		if err != nil || len(queued) != 1 {
			t.Fatal(queued, err)
		}
		defer func() { _ = a.store.DeleteKeys([][]byte{queued[0].Key}) }()
		var snap proto.SensorSnapshot
		var st proto.PatchStatus
		if json.Unmarshal(queued[0].Msg.Payload, &snap) != nil || json.Unmarshal(snap.Data, &st) != nil {
			t.Fatal("unreadable patch status")
		}
		return st.Error
	}
	for _, s := range []string{long, even} {
		for what, got := range map[string]string{
			"command line":        truncate(s, maxCmdlineChars),
			"command output":      firstLine(s),
			"compliance detail":   evaluateCheck(t.Context(), proto.ComplianceCheck{Rules: []string{"f:/no/such/" + s}}).Detail,
			"patch check's error": statusOf(s),
		} {
			if got == "" || !utf8.ValidString(got) || strings.ContainsRune(got, utf8.RuneError) {
				t.Errorf("%s: ends %q", what, got[max(0, len(got)-12):])
			}
		}
	}
	if got := truncate("é", 2); got != "é" {
		t.Errorf("a text that fits became %q", got)
	}
}
