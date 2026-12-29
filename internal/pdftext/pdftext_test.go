package pdftext

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// file builds a PDF from numbered object bodies. There is no cross-reference
// table worth the name, which is also what a damaged file looks like.
type file struct {
	bytes.Buffer
	n int
}

func newFile() *file { f := &file{}; f.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"); return f }

func (f *file) add(body string) int {
	f.n++
	fmt.Fprintf(f, "%d 0 obj\n%s\nendobj\n", f.n, body)
	return f.n
}

func deflate(s string) string {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func (f *file) stream(dict, body string) int {
	z := deflate(body)
	return f.add(fmt.Sprintf("<</Filter/FlateDecode/Length %d%s>>stream\n%s\nendstream", len(z), dict, z))
}

func (f *file) done() []byte {
	fmt.Fprintf(f, "trailer\n<</Size %d>>\nstartxref\n0\n%%%%EOF", f.n+1)
	return f.Bytes()
}

// page builds a one-page file with a font F1 (its dictionary given) that
// shows content.
func page(font, content string) []byte {
	f := newFile()
	fn := f.add(font)
	c := f.stream("", content)
	f.add(fmt.Sprintf("<</Type/Page/MediaBox[0 0 612 792]/Resources<</Font<</F1 %d 0 R>>>>/Contents %d 0 R>>", fn, c))
	return f.done()
}

const helvetica = "<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>"

func extract(t *testing.T, data []byte) (string, bool, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return Extract(ctx, data, 8<<20)
}

func TestTextOperators(t *testing.T) {
	cases := []struct{ name, content, want string }{
		{"one string", "BT /F1 12 Tf 72 700 Td (card 4111 1111 1111 1111) Tj ET", "card 4111 1111 1111 1111"},
		{"escapes", `BT /F1 12 Tf (a\(b\)c \101\\ (nested)) Tj ET`, `a(b)c A\ (nested)`},
		{"hex string", "BT /F1 12 Tf <48 65 6C6c 6F> Tj ET", "Hello"},
		{"kerning does not split a number", "BT /F1 12 Tf [(41)20(11 11)-30(11)] TJ ET", "4111 1111"},
		{"a wide adjustment is a space", "BT /F1 12 Tf [(first)-300(second)] TJ ET", "first second"},
		{"digit by digit", "BT /F1 10 Tf 100 700 Td (0) Tj 5.56 0 Td (7) Tj 5.56 0 Td (8) Tj 5.56 0 Td (-) Tj ET", "078-"},
		{"digit by digit, each placed on its own", "BT /F1 10 Tf 1 0 0 1 100 700 Tm (1) Tj ET BT 1 0 0 1 105.56 700 Tm (2) Tj ET", "12"},
		{"columns", "BT /F1 10 Tf 100 700 Td (Name) Tj 200 0 Td (Number) Tj ET", "Name Number"},
		{"lines", "BT /F1 10 Tf 12 TL 100 700 Td (one) Tj T* (two) Tj (three) ' ET", "one\ntwo\nthree"},
		{"scaled by cm", "q .1 0 0 .1 0 0 cm BT /F1 100 Tf 1000 7000 Td (1) Tj 55.6 0 Td (2) Tj ET Q", "12"},
		{"accents", "BT /F1 10 Tf (Jos\\351 M\\374ller) Tj ET", "José Müller"},
		{"a comment and an inline image", "% (no) Tj\nBI /W 2 /H 1 ID \x01(EIx) Tj EI BT /F1 10 Tf (yes) Tj ET", "yes"},
		{"unbalanced Q", "Q Q BT /F1 10 Tf (fine) Tj ET Q", "fine"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, partial, err := extract(t, page(helvetica, c.content))
			if err != nil || partial || strings.TrimSpace(got) != c.want {
				t.Errorf("got %q partial=%v err=%v, want %q", got, partial, err, c.want)
			}
		})
	}
}

func TestToUnicode(t *testing.T) {
	f := newFile()
	m := f.stream("", `/CIDInit /ProcSet findresource begin begincmap
1 begincodespacerange <0000> <FFFF> endcodespacerange
2 beginbfchar <0001> <0043> <0002> <0066006C> endbfchar
2 beginbfrange <0010> <0019> <0030> <0020> <0021> [<00E9> <D83DDE00>] endbfrange
endcmap`)
	inner := f.add("<</Type/Font/Subtype/CIDFontType2/DW 500/W[16 25 500]>>")
	font := f.add(fmt.Sprintf("<</Type/Font/Subtype/Type0/Encoding/Identity-H/ToUnicode %d 0 R/DescendantFonts[%d 0 R]>>", m, inner))
	c := f.stream("", "BT /F1 10 Tf <0001 0002 0014 0011 0020 0021> Tj ET")
	f.add(fmt.Sprintf("<</Type/Page/Resources<</Font<</F1 %d 0 R>>>>/Contents[%d 0 R]>>", font, c))
	got, partial, err := extract(t, f.done())
	if err != nil || partial || strings.TrimSpace(got) != "Cfl41é😀" {
		t.Errorf("got %q partial=%v err=%v", got, partial, err)
	}
}

func TestDifferencesEncoding(t *testing.T) {
	got, partial, err := extract(t, page("<</Type/Font/Subtype/Type1/BaseFont/X/Encoding<</Differences[1/four/one/hyphen 65/uni00E9/eacute/one.tabular]>>>>",
		"BT /F1 10 Tf (\\001\\002\\002\\003ABC) Tj ET"))
	if err != nil || partial || strings.TrimSpace(got) != "411-éé1" {
		t.Errorf("got %q partial=%v err=%v", got, partial, err)
	}
}

// What current producers write: everything but the streams packed into
// compressed object streams, resources inherited, text in a form, a predictor.
func TestObjectStreamsFormsAndInheritance(t *testing.T) {
	f := newFile()
	form := f.stream("/Type/XObject/Subtype/Form/Matrix[1 0 0 1 0 0]", "BT /F1 10 Tf (in the form) Tj ET")
	c := f.stream("", "/X1 Do")
	objs := []string{
		"<</Type/Pages/Kids[21 0 R]/Resources<</Font<</F1 22 0 R>>/XObject<</X1 " + fmt.Sprint(form) + " 0 R>>>>>>",
		"<</Type/Page/Parent 20 0 R/Contents " + fmt.Sprint(c) + " 0 R>>",
		helvetica,
		"<</FT/Tx/T(ssn)/V(\xfe\xff\x000\x007\x008)>>",
	}
	head, body := "", ""
	for i, o := range objs {
		head += fmt.Sprintf("%d %d ", 20+i, len(body))
		body += o + " "
	}
	plain := head + body
	// The PNG "up" predictor, over rows of eight.
	for len(plain)%8 != 0 {
		plain += " "
	}
	rows, prev := "", make([]byte, 8)
	for i := 0; i < len(plain); i += 8 {
		row := []byte(plain[i : i+8])
		rows += "\x02"
		for j := range row {
			rows += string([]byte{row[j] - prev[j]})
		}
		prev = row
	}
	f.stream(fmt.Sprintf("/Type/ObjStm/N %d/First %d/DecodeParms<</Predictor 12/Columns 8>>", len(objs), len(head)), rows)
	got, partial, err := extract(t, f.done())
	if err != nil || partial || !strings.Contains(got, "in the form") || !strings.Contains(got, "078") {
		t.Errorf("got %q partial=%v err=%v", got, partial, err)
	}
}

func TestUnreadableIsSaid(t *testing.T) {
	image := newFile()
	im := image.add("<</Type/XObject/Subtype/Image/Filter/DCTDecode/Length 3>>stream\nabc\nendstream")
	c := image.stream("", "q 612 0 0 792 0 0 cm /Im1 Do Q")
	image.add(fmt.Sprintf("<</Type/Page/Resources<</XObject<</Im1 %d 0 R>>>>/Contents %d 0 R>>", im, c))

	encrypted := newFile()
	encrypted.WriteString("trailer <</Encrypt 9 0 R>>\n")
	encrypted.add("<</Type/Page>>")

	encryptedXRef := newFile()
	encryptedXRef.stream("/Type/XRef/Encrypt 9 0 R", "x")

	for name, c := range map[string]struct {
		data []byte
		want error
	}{
		"an image of text":    {image.done(), ErrNoText},
		"encrypted":           {encrypted.done(), ErrEncrypted},
		"encrypted, new kind": {encryptedXRef.done(), ErrEncrypted},
		"empty":               {[]byte("%PDF-1.4\n"), ErrNoText},
		"not a PDF":           {[]byte("hello"), ErrNotPDF},
		"no contents":         {page(helvetica, ""), ErrNoText},
	} {
		if text, _, err := extract(t, c.data); !errors.Is(err, c.want) || text != "" {
			t.Errorf("%s: %q, %v", name, text, err)
		}
	}
}

func TestPartlyReadableIsSaid(t *testing.T) {
	// A page of text and a scanned one.
	f := newFile()
	fn := f.add(helvetica)
	im := f.add("<</Type/XObject/Subtype/Image/Length 0>>stream\n\nendstream")
	c1 := f.stream("", "BT /F1 10 Tf (readable) Tj ET")
	c2 := f.stream("", "q 612 0 0 792 0 0 cm /Im1 Do Q BT /F1 8 Tf (Page 2) Tj ET")
	res := fmt.Sprintf("/Resources<</Font<</F1 %d 0 R>>/XObject<</Im1 %d 0 R>>>>", fn, im)
	f.add(fmt.Sprintf("<</Type/Page%s/Contents %d 0 R>>", res, c1))
	f.add(fmt.Sprintf("<</Type/Page%s/Contents %d 0 R>>", res, c2))

	lzw := newFile()
	fn = lzw.add(helvetica)
	c1 = lzw.stream("", "BT /F1 10 Tf (readable) Tj ET")
	c2 = lzw.add("<</Filter/LZWDecode/Length 3>>stream\nabc\nendstream")
	lzw.add(fmt.Sprintf("<</Type/Page/Resources<</Font<</F1 %d 0 R>>>>/Contents[%d 0 R %d 0 R]>>", fn, c1, c2))

	for name, data := range map[string][]byte{
		"a scanned page":       f.done(),
		"an unsupported part":  lzw.done(),
		"a font without codes": page("<</Type/Font/Subtype/Type0/Encoding/Identity-H/DescendantFonts[]>>", "BT /F1 10 Tf <00010002> Tj ET BT (x) Tj ET"),
	} {
		if text, partial, err := extract(t, data); err != nil || !partial || text == "" {
			t.Errorf("%s: %q partial=%v err=%v", name, text, partial, err)
		}
	}
}

// Files built to cost far more than their size. Each must end in time and
// inside the memory an agent may use.
func TestHostileFilesAreBounded(t *testing.T) {
	bomb := deflate(strings.Repeat("(aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa) Tj ", 2<<20))
	bombs := newFile()
	fn := bombs.add(helvetica)
	for range 20 {
		c := bombs.add(fmt.Sprintf("<</Filter/FlateDecode/Length %d>>stream\n%s\nendstream", len(bomb), bomb))
		bombs.add(fmt.Sprintf("<</Type/Page/Resources<</Font<</F1 %d 0 R>>>>/Contents %d 0 R>>", fn, c))
	}

	doubleBomb := newFile()
	twice := deflate(deflate(strings.Repeat("\x00", 200<<20)))
	c := doubleBomb.add(fmt.Sprintf("<</Filter[/FlateDecode/FlateDecode]/Length %d>>stream\n%s\nendstream", len(twice), twice))
	doubleBomb.add(fmt.Sprintf("<</Type/Page/Contents %d 0 R>>", c))

	// Each form paints the next a hundred times.
	forms := newFile()
	for i := range 12 {
		forms.stream(fmt.Sprintf("/Subtype/Form/Resources<</XObject<</X %d 0 R>>>>", i+2), strings.Repeat("/X Do ", 100))
	}
	forms.add("<</Type/Page/Resources<</XObject<</X 1 0 R>>>>/Contents 1 0 R>>")

	loops := newFile()
	loops.add("<</Type/Page/Parent 1 0 R/Contents 2 0 R>>")
	loops.add("2 0 R")
	loops.stream("/Subtype/Form/Resources<</XObject<</X 3 0 R>>>>", "/X Do")
	loops.add("<</Type/Page/Resources<</XObject<</X 3 0 R>>>>/Contents 3 0 R>>")

	fonts := newFile()
	var refs, use strings.Builder
	for i := range 3000 {
		n := fonts.add("<</Subtype/CIDFontType2/W[0 65535 500]>>")
		n = fonts.add(fmt.Sprintf("<</Subtype/Type0/DescendantFonts[%d 0 R]>>", n))
		fmt.Fprintf(&refs, "/F%d %d 0 R", i, n)
		fmt.Fprintf(&use, "/F%d 1 Tf (ab) Tj ", i)
	}
	c = fonts.stream("", use.String())
	fonts.add(fmt.Sprintf("<</Type/Page/Resources<</Font<<%s>>>>/Contents %d 0 R>>", refs.String(), c))

	cases := map[string][]byte{
		"decompression bombs":   bombs.done(),
		"a bomb in a bomb":      doubleBomb.done(),
		"forms painting forms":  forms.done(),
		"references in a loop":  loops.done(),
		"wide fonts":            fonts.done(),
		"open brackets":         []byte("%PDF-1.4\n1 0 obj" + strings.Repeat("[", 4<<20)),
		"open dictionaries":     []byte("%PDF-1.4\n" + strings.Repeat("1 0 obj<</A", 400_000)),
		"endless objects":       []byte("%PDF-1.4\n" + strings.Repeat("1 0 obj ", 1_000_000)),
		"unfinished streams":    []byte("%PDF-1.4\n" + strings.Repeat("1 0 obj<<>>stream\n", 400_000)),
		"many trailers":         []byte("%PDF-1.4\n" + strings.Repeat("trailer<<", 800_000)),
		"an unfinished string":  []byte("%PDF-1.4\n" + strings.Repeat("1 0 obj(", 800_000)),
		"a page of open quotes": page(helvetica, strings.Repeat("[(", 2<<20)),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if len(data) > 8<<20 {
				t.Fatalf("the test's file is %d bytes; the agent reads at most 8 MiB", len(data))
			}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			peak := make(chan uint64)
			stop := make(chan struct{})
			go func() {
				var most uint64
				for {
					select {
					case <-stop:
						peak <- most
						return
					case <-time.After(10 * time.Millisecond):
						runtime.ReadMemStats(&after)
						most = max(most, after.HeapInuse)
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			began := time.Now()
			_, _, _ = Extract(ctx, data, 8<<20)
			took := time.Since(began)
			close(stop)
			used := int64(<-peak) - int64(before.HeapInuse)
			t.Logf("%s, %d MiB", took.Round(time.Millisecond), used>>20)
			if took > 4*time.Second {
				t.Errorf("took %s with one second allowed", took)
			}
			if used > 256<<20 {
				t.Errorf("held %d MiB", used>>20)
			}
		})
	}
}

func TestTextIsCappedAndSaid(t *testing.T) {
	data := page(helvetica, "BT /F1 10 Tf "+strings.Repeat("(aaaaaaaaaa) Tj ", 1000)+"ET")
	text, partial, err := Extract(context.Background(), data, 500)
	if err != nil || !partial || len(text) > 520 {
		t.Errorf("%d bytes, partial=%v, %v", len(text), partial, err)
	}
}

// TestRealFile prints what is read from a file, for comparing producers by
// eye: MUSTRA_PDF=/path/file.pdf go test ./internal/pdftext -run RealFile -v
func TestRealFile(t *testing.T) {
	path := os.Getenv("MUSTRA_PDF")
	if path == "" {
		t.Skip("set MUSTRA_PDF")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	text, partial, err := extract(t, data)
	t.Logf("%d bytes of text in %s, partial=%v, err=%v\n%s", len(text), time.Since(began), partial, err, text[:min(len(text), 4000)])
}

func FuzzExtract(f *testing.F) {
	f.Add(page(helvetica, "BT /F1 12 Tf 72 700 Td [(4111)-300(1111)] TJ (x) ' ET"))
	f.Add(page("<</Type/Font/Subtype/Type1/Encoding<</Differences[1/four 300/one -5/x]>>/Widths[1 2]/FirstChar 250>>", "BI ID EI Q q cm BT (\\001) Tj ET"))
	f.Add([]byte("%PDF-1.4\n1 0 obj<</Type/ObjStm/N 2/First 9>>stream\n5 0 6 -1 <</Type/Page/Contents 1 0 R>>endstream endobj trailer<</Root 1 0 R"))
	cmap := newFile()
	m := cmap.stream("", "beginbfrange <00><FF><0041> <01><00>[<41><42>] endbfrange beginbfchar <0001><D800> <> <> endbfchar")
	fn := cmap.add(fmt.Sprintf("<</Subtype/Type0/ToUnicode %d 0 R/DescendantFonts[<</W[1[2 3]4 5 6]>>]>>", m))
	c := cmap.add("<</Filter[/ASCIIHexDecode/A85]/Length 4>>stream\n3c7e>\nendstream")
	c2 := cmap.stream("/DecodeParms<</Predictor 15/Columns 3/Colors 4>>", "\x04abcdefghijkl\x03abc")
	cmap.add(fmt.Sprintf("<</Type/Page/Resources<</Font<</F1 %d 0 R>>>>/Contents[%d 0 R %d 0 R]>>", fn, c, c2))
	f.Add(cmap.done())
	f.Add([]byte("1 0 obj<</Filter/LZW/Length 9>>stream\n\x80\x0b\x60\x50\x22\x0c\x0c\x85\x01\nendstream endobj 2 0 obj<</Type/Page/Contents 1 0 R>>endobj"))
	for _, kind := range []string{"rc4", "aes128", "aes256"} {
		f.Add(testFile(f, "encrypted-"+kind+".pdf"))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		undoLZW(data, len(data)&1, 1<<16)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		data = append([]byte("%PDF-1.4\n"), data...)
		text, _, err := Extract(ctx, data, 1<<16)
		if err != nil && text != "" {
			t.Errorf("text with an error: %q", text)
		}
		if len(text) > 1<<16+64 {
			t.Errorf("%d bytes of text", len(text))
		}
		// The content reader directly, where the interesting state is.
		d := open(ctx, nil)
		(&reader{d: d, max: 1 << 16, state: state{ctm: identity, scale: 1}}).run(data, nil, 0)
		d.charMap(data)
	})
}
