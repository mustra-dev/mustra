package yara

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The examples are the ones in YARA's documentation ("XOR strings" and
// "Base64 strings" in Writing YARA rules, 4.5) and the cases of libyara's own
// tests/test-rules.c.

const cannot = "This program cannot"

func xored(b []byte, key byte) []byte {
	out := bytes.Clone(b)
	for i := range out {
		out[i] ^= key
	}
	return out
}

// check compiles one string with a condition and says whether it holds.
func check(t *testing.T, str, cond string, data []byte) bool {
	t.Helper()
	rs, err := Compile("rule r { strings: $a = " + str + " condition: " + cond + " }")
	if err != nil {
		t.Fatalf("%s: %v", str, err)
	}
	return len(rs.Scan(data, ScanOptions{}).Matches) == 1
}

func TestXorDocumentation(t *testing.T) {
	// XorExample2's and XorExample4's written-out strings.
	for _, c := range []struct{ mods, data string }{
		{"xor", "This program cannot"},
		{"xor", "Uihr!qsnfs`l!b`oonu"},
		{"xor", "Vjkq\"rpmepco\"acllmv"},
		{"xor wide", "T\x00h\x00i\x00s\x00 \x00p\x00r\x00o\x00g\x00r\x00a\x00m\x00 \x00c\x00a\x00n\x00n\x00o\x00t\x00"},
		{"xor wide", "U\x01i\x01h\x01r\x01!\x01q\x01s\x01n\x01f\x01s\x01`\x01l\x01!\x01b\x01`\x01o\x01o\x01n\x01u\x01"},
		{"xor wide", "V\x02j\x02k\x02q\x02\"\x02r\x02p\x02m\x02e\x02p\x02c\x02o\x02\"\x02a\x02c\x02l\x02l\x02m\x02v\x02"},
	} {
		if !check(t, `"`+cannot+`" `+c.mods, fmt.Sprintf("#a == 1 and @a == 3 and !a == %d", len(c.data)), []byte("..\n"+c.data+"\n")) {
			t.Errorf("%s did not match %q", c.mods, c.data)
		}
	}
	// libyara's xor.out, xorwide.out and xorwideandascii.out: every key.
	var ascii, wide []byte
	for k := range 256 {
		ascii = append(append(ascii, xored([]byte(cannot), byte(k))...), 0xEE, 0x11)
		wide = append(append(wide, xored(widen([]byte(cannot)), byte(k))...), 0xEE, 0x11)
	}
	both := append(bytes.Clone(ascii), wide...)
	for _, c := range []struct {
		mods string
		data []byte
		want int
	}{
		{"xor", ascii, 256}, {"xor ascii", ascii, 256}, {"xor(1-0x10)", ascii, 16}, {"xor(0x01-0xff)", ascii, 255}, {"xor wide", ascii, 0},
		{"xor wide", wide, 256}, {"xor(1-16) wide", wide, 16}, {"xor(1) wide", wide, 1}, {"xor ascii", wide, 0},
		{"xor wide ascii", both, 512}, {"wide xor(0) ascii", both, 2}, {"wide ascii", both, 2},
	} {
		if !check(t, `"`+cannot+`" `+c.mods, fmt.Sprintf("#a == %d", c.want), c.data) {
			t.Errorf("%s: not %d matches", c.mods, c.want)
		}
	}
}

func TestXorEdges(t *testing.T) {
	// fullword looks at the neighbouring bytes as they are in the file.
	enc := xored([]byte("domain"), 0x05)
	if !check(t, `"domain" xor fullword`, "$a", append([]byte("--"), append(enc, '-')...)) ||
		check(t, `"domain" xor fullword`, "$a", append([]byte("-x"), append(enc, '-')...)) {
		t.Error("fullword with xor")
	}
	// One character matches any byte a key can reach.
	if !check(t, `"A" xor(1-2)`, "#a == 2 and @a[1] == 1 and @a[2] == 2", []byte("AC@A")) {
		t.Error("single character")
	}
	if check(t, `"abc" xor`, "$a", []byte("ab")) || check(t, `"abc" xor`, "$a", nil) {
		t.Error("matched data shorter than the string")
	}
	// The matches of both forms are counted in file order.
	data := append(xored(widen([]byte("abcd")), 9), append([]byte("...."), xored([]byte("abcd"), 7)...)...)
	if !check(t, `"abcd" xor wide ascii`, "@a[1] == 0 and !a[1] == 8 and @a[2] == 12 and !a[2] == 4", data) {
		t.Error("order of matches")
	}
}

func TestBase64Documentation(t *testing.T) {
	for _, perm := range []string{"VGhpcyBwcm9ncmFtIGNhbm5vd", "RoaXMgcHJvZ3JhbSBjYW5ub3", "UaGlzIHByb2dyYW0gY2Fubm90"} {
		if !check(t, `"`+cannot+`" base64`, fmt.Sprintf("@a == 1 and !a == %d", len(perm)), []byte("#"+perm+"#")) {
			t.Errorf("base64 did not match %s", perm)
		}
		if !check(t, `"`+cannot+`" base64wide`, fmt.Sprintf("@a == 1 and !a == %d", 2*len(perm)), append([]byte("#"), widen([]byte(perm))...)) {
			t.Errorf("base64wide did not match %s", perm)
		}
	}
	// The plaintext is never searched for, in either form.
	plain := append([]byte(cannot), widen([]byte(cannot))...)
	if check(t, `"`+cannot+`" base64 base64wide wide ascii`, "$a", plain) {
		t.Error("the plaintext matched")
	}
	// wide applies before the encoding, base64wide after it.
	wide := []byte(base64.StdEncoding.EncodeToString(widen([]byte(cannot))))
	ascii := []byte(base64.StdEncoding.EncodeToString([]byte(cannot)))
	for _, c := range []struct {
		mods string
		data []byte
		want bool
	}{
		{"base64", ascii, true}, {"base64 ascii", ascii, true}, {"base64 wide", ascii, false}, {"base64 wide ascii", ascii, true},
		{"base64 wide", wide, true}, {"base64", wide, false}, {"base64 ascii wide", wide, true},
		{"base64wide", ascii, false}, {"base64wide", widen(ascii), true}, {"base64wide wide", widen(wide), true}, {"base64wide", widen(wide), false},
		{"base64 base64wide", ascii, true}, {"base64 base64wide", widen(ascii), true},
	} {
		if got := check(t, `"`+cannot+`" `+c.mods, "$a", c.data); got != c.want {
			t.Errorf("%s on %.12q: %v", c.mods, c.data, got)
		}
	}
	// The documented collision, and what a single character matches.
	if !check(t, `"Dhis program cannow" base64`, "$a", []byte("RoaXMgcHJvZ3JhbSBjYW5ub3")) {
		t.Error("the documented collision did not match")
	}
	// "a" is searched for as Y, the start of a group, and h, the end of one.
	for _, s := range []string{"`", "b", "c", "AA!", "AA\xA1", "AA\xE1"} {
		if !check(t, `"a" base64`, "$a", []byte(base64.StdEncoding.EncodeToString([]byte(s)))) {
			t.Errorf("\"a\" base64 did not match the encoding of %q", s)
		}
	}
}

func TestBase64Alphabet(t *testing.T) {
	const alphabet = "!@#$%^&*(){}[].,|ABCDEFGHIJ\x09LMNOPQRSTUVWXYZabcdefghijklmnopqrstu"
	const source = `"!@#$%^&*(){}[].,|ABCDEFGHIJ\x09LMNOPQRSTUVWXYZabcdefghijklmnopqrstu"`
	enc := base64.NewEncoding(alphabet)
	for lead := range 3 {
		data := []byte(enc.EncodeToString([]byte("zz"[:lead] + cannot + " be run")))
		if !check(t, `"`+cannot+`" base64(`+source+`)`, "#a == 1", data) {
			t.Errorf("behind %d bytes: no match", lead)
		}
		if check(t, `"`+cannot+`" base64`, "$a", data) {
			t.Error("the standard alphabet matched")
		}
		if !check(t, `"`+cannot+`" base64(`+source+`) base64wide(`+source+`)`, "#a == 1", widen(data)) {
			t.Error("base64wide with an alphabet")
		}
	}
}

func TestEncodingRefusals(t *testing.T) {
	short, other := `"AXS"`, `"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ,."`
	for str, want := range map[string]string{
		`"ab" xor nocase`:                       "cannot be used together",
		`"ab" nocase xor`:                       "cannot be used together",
		`"ab" xor base64`:                       "cannot be used together",
		`"ab" base64wide xor(1-2)`:              "cannot be used together",
		`"ab" base64 nocase`:                    "cannot be used together",
		`"ab" base64wide nocase`:                "cannot be used together",
		`"ab" base64 fullword`:                  "cannot be used together",
		`"ab" fullword base64wide`:              "cannot be used together",
		`"ab" xor xor`:                          "duplicate modifier",
		`"ab" base64 base64`:                    "duplicate modifier",
		`"ab" xor(300)`:                         "0 to 255",
		`"ab" xor(0-256)`:                       "0 to 255",
		`"ab" xor(200-10)`:                      "starts above its end",
		`"ab" xor(-1)`:                          "expected a number",
		`"ab" xor()`:                            "expected a number",
		`"ab" xor(1`:                            "expected )",
		`"ab" base64(` + short + `)`:            "64 bytes long",
		`"ab" base64wide(` + short + `)`:        "64 bytes long",
		`"ab" base64()`:                         "expected a string",
		`"ab" base64 base64wide(` + other + `)`: "same alphabet",
		`{ 01 02 03 04 } xor`:                   "cannot be used on a hex string",
		`{ 01 02 03 04 } base64`:                "cannot be used on a hex string",
		`/ab+c/ xor`:                            "cannot be used on a regular expression",
		`/ab+c/ base64wide`:                     "cannot be used on a regular expression",
	} {
		_, err := Compile("rule r { strings: $a = " + str + " condition: $a }")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", str, err, want)
		}
	}
	if _, err := Compile(`rule r { strings: $a = "ab" xor private $b = "cd" base64 private condition: all of them }`); err != nil {
		t.Error(err)
	}
}

func TestRuleLevel(t *testing.T) {
	for str, want := range map[string]int{`"xor base64" wide`: 1, `"ab" xor(3)`: 2, `"ab" base64`: 2, `"ab" base64wide`: 2} {
		rs, err := Compile("rule r { strings: $a = " + str + " condition: $a }")
		if err != nil || rs.Rules[0].Level() != want {
			t.Errorf("%s: %v %v", str, rs, err)
		}
	}
	for cond, want := range map[string]int{`pe.is_pe`: 3, `pe.imports("a", "b")`: 3, `pe.imports(1, "a", "b")`: 4, `pe.is_signed`: 4,
		`for any s in pe.signatures : ( s.valid_on(1) )`: 4, `elf.import_md5() == "x"`: 4, `math.max(1, pe.IMPORT_ANY) == 1 or 1.5 > 1`: 4} {
		rs, err := Compile(allModules + "rule used { condition: " + cond + " }\nrule r { condition: used }\nrule other { condition: true }")
		if err != nil || rs.Rules[0].Level() != want || rs.Rules[1].Level() != want || rs.Rules[2].Level() != 1 {
			t.Errorf("%s: %v %v", cond, rs, err)
		}
	}
}

// An xor string costs a few passes over the file whatever its range, on the
// data that is worst for it too: a constant run offers a candidate at every
// offset.
func TestXorIsBounded(t *testing.T) {
	data := bytes.Repeat([]byte{'A'}, 16<<20)
	start := time.Now()
	if check(t, `"BBBBBBBB" xor(0x80-0xff) wide ascii`, "$a", data) {
		t.Error("matched a key outside the range")
	}
	if !check(t, `"BBBBBBBB" xor`, fmt.Sprintf("#a == %d", MaxMatchesPerString), data) {
		t.Error("the match cap")
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %s", d)
	}
	rs, _ := Compile(`rule r { strings: $a = "abc" base64 base64wide wide ascii condition: $a }`)
	if n := len(rs.Rules[0].strs[0].patterns); n != 12 {
		t.Errorf("%d base64 patterns", n)
	}
}
