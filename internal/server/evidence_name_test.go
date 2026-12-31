package server

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEvidenceNameIsCutBetweenCharacters(t *testing.T) {
	for in, want := range map[string]string{"..": "evidence.bin", "": "evidence.bin", `C:\a\b|c.txt`: "b_c.txt", "報告.txt": "報告.txt"} {
		if got := sanitizeEvidenceName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for pad := range 4 {
		in := strings.Repeat("x", pad) + strings.Repeat("報告", 40)
		if got := sanitizeEvidenceName(in); !utf8.ValidString(got) || !strings.HasPrefix(in, got) || len(got) > 150 || len(got) < 148 {
			t.Errorf("cut to %q (%d bytes)", got, len(got))
		}
	}
}
