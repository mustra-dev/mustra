package pdftext

import (
	"bytes"
	"compress/lzw"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testFile(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The files are qpdf's: RC4, AES-128 and AES-256, the last two with packed
// objects, and one that asks for a password.
func TestEncryptedWithoutAPassword(t *testing.T) {
	for _, kind := range []string{"rc4", "aes128", "aes256"} {
		text, partial, err := extract(t, testFile(t, "encrypted-"+kind+".pdf"))
		if err != nil || partial || !strings.Contains(text, "card 4111 1111 1111 1111") || !strings.Contains(text, "a note on the page") {
			t.Errorf("%s: %q partial=%v err=%v", kind, text, partial, err)
		}
	}
	if text, _, err := extract(t, testFile(t, "encrypted-password.pdf")); !errors.Is(err, ErrEncrypted) || text != "" {
		t.Errorf("one with a password: %q %v", text, err)
	}
}

// What an encryption dictionary says is the file's word: none of it may bring
// the reader down, and none of it passes for a file that opened.
func TestDamagedEncryption(t *testing.T) {
	for _, kind := range []string{"rc4", "aes128", "aes256"} {
		good := testFile(t, "encrypted-"+kind+".pdf")
		at := bytes.Index(good, []byte("/Filter /Standard"))
		if at < 0 {
			t.Fatalf("%s: no encryption dictionary", kind)
		}
		for i := max(16, at-700); i < min(len(good), at+700); i++ {
			bad := bytes.Clone(good)
			bad[i] ^= 1
			if _, _, err := extract(t, bad); err != nil && !errors.Is(err, ErrEncrypted) && !errors.Is(err, ErrNoText) {
				t.Fatalf("%s, byte %d: %v", kind, i, err)
			}
		}
	}
	for _, dict := range []string{"/Filter/Standard/V 5/R 6/U()/UE()", "/Filter/Standard/V 5/R 9/U(x)", "/Filter/Standard/V 4/R 4/StmF/X/StrF/X/CF<</X<</CFM/New>>>>",
		"/Filter/Standard/V 2/R 3/Length -8/O()/U()", "/Filter/Standard/V 99999999999999", "/Filter/Other"} {
		f := newFile()
		f.WriteString("trailer <</Encrypt <<" + dict + ">>>>\n")
		if _, _, err := extract(t, f.done()); !errors.Is(err, ErrEncrypted) {
			t.Errorf("%s: %v", dict, err)
		}
	}
}

func TestLZW(t *testing.T) {
	// The example in the format's own text.
	if got, ok := undoLZW([]byte{0x80, 0x0B, 0x60, 0x50, 0x22, 0x0C, 0x0C, 0x85, 0x01}, 1, 100); !ok || string(got) != "-----A---B" {
		t.Errorf("%q %v", got, ok)
	}
	var want bytes.Buffer
	for i := range 1200 {
		fmt.Fprintf(&want, "line %d of the text, card %d\n", i*i%977, i*7919%100000)
	}
	// By pypdf, long enough for the table to fill and start again.
	early := testFile(t, "text.lzw")
	if got, ok := undoLZW(early, 1, 1<<20); !ok || !bytes.Equal(got, want.Bytes()) {
		t.Errorf("%d bytes of %d, %v", len(got), want.Len(), ok)
	}
	var late bytes.Buffer
	w := lzw.NewWriter(&late, lzw.MSB, 8)
	w.Write(want.Bytes())
	w.Close()
	if got, ok := undoLZW(late.Bytes(), 0, 1<<20); !ok || !bytes.Equal(got, want.Bytes()) {
		t.Errorf("without the early change: %d bytes of %d, %v", len(got), want.Len(), ok)
	}
	if got, ok := undoLZW(early, 1, 500); ok || len(got) > 500 {
		t.Errorf("room for 500 bytes: %d, %v", len(got), ok)
	}
	if got, ok := undoLZW(early[:300], 1, 1<<20); ok || !bytes.HasPrefix(want.Bytes(), got) || len(got) < 300 {
		t.Errorf("cut off: %d, %v", len(got), ok)
	}
}

func TestLZWContent(t *testing.T) {
	var z bytes.Buffer
	w := lzw.NewWriter(&z, lzw.MSB, 8)
	w.Write([]byte("BT /F1 10 Tf (card 4111 1111 1111 1111) Tj ET"))
	w.Close()
	f := newFile()
	fn := f.add(helvetica)
	c := f.add(fmt.Sprintf("<</Filter/LZWDecode/DecodeParms<</EarlyChange 0>>/Length %d>>stream\n%s\nendstream", z.Len(), z.String()))
	f.add(fmt.Sprintf("<</Type/Page/MediaBox[0 0 612 792]/Resources<</Font<</F1 %d 0 R>>>>/Contents %d 0 R>>", fn, c))
	if text, partial, err := extract(t, f.done()); err != nil || partial || !strings.Contains(text, "4111 1111 1111 1111") {
		t.Errorf("%q partial=%v err=%v", text, partial, err)
	}
}
