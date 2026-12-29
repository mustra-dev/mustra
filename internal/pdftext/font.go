package pdftext

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxFontMapped = 100_000
	maxMapped     = 400_000
	maxFonts      = 1_000
	unknown       = "\uFFFD"
)

// font turns the codes of a shown string into text, and says how wide each
// is so that the space between two strings can be told from none.
type font struct {
	wide    bool // two bytes a code
	utf16   bool // the codes are UTF-16
	chars   *charMap
	simple  *[256]string
	widths  []widthRange
	defW    float64
	guessed bool // nothing in the file says what its codes stand for
}

// widthRange is one width for a run of codes, for the same reason charRange
// is one: "0 65535 500" is eleven bytes.
type widthRange struct {
	lo, hi int
	w      float64
}

func (f *font) width(code int) float64 {
	i, _ := slices.BinarySearchFunc(f.widths, code, func(r widthRange, c int) int {
		if r.lo <= c {
			return -1
		}
		return 1
	})
	if i > 0 && code <= f.widths[i-1].hi {
		return f.widths[i-1].w
	}
	return f.defW
}

func (f *font) sortWidths() {
	slices.SortStableFunc(f.widths, func(a, b widthRange) int { return cmp.Compare(a.lo, b.lo) })
}

// charMap is a ToUnicode map, kept as ranges: a range costs a few bytes to
// write and may name millions of codes.
type charMap struct{ ranges []charRange }

type charRange struct {
	lo, hi uint32
	to     string // for lo; later codes count up from its last character
}

func (m *charMap) lookup(code uint32) (string, bool) {
	i, _ := slices.BinarySearchFunc(m.ranges, code, func(r charRange, c uint32) int {
		if r.lo <= c {
			return -1
		}
		return 1
	})
	if i == 0 {
		return "", false
	}
	r := m.ranges[i-1]
	if code > r.hi {
		return "", false
	}
	if code == r.lo {
		return r.to, true
	}
	last, n := utf8.DecodeLastRuneInString(r.to)
	next := int64(last) + int64(code-r.lo)
	if n == 0 || next > utf8.MaxRune {
		return "", false
	}
	return r.to[:len(r.to)-n] + string(rune(next)), true
}

func (d *document) charMap(body []byte) *charMap {
	m := &charMap{}
	add := func(lo, hi, to any) {
		l, ok1 := lo.(str)
		h, ok2 := hi.(str)
		t, ok3 := to.(str)
		if !ok1 || !ok2 || !ok3 || len(l) > 4 || len(h) > 4 {
			return
		}
		if len(m.ranges) >= maxFontMapped || d.mapped >= maxMapped {
			d.partial = true
			return
		}
		if len(t) > 32 {
			t = t[:32]
		}
		if r := (charRange{lo: codeOf(l), hi: codeOf(h), to: utf16Text(t)}); r.lo <= r.hi {
			d.mapped++
			m.ranges = append(m.ranges, r)
		}
	}
	l := &lexer{b: body}
	next := func() any { l.nodes = 0; return l.value(0, false) }
	for l.pos < len(body) && !d.stopped() {
		switch next() {
		case op("beginbfchar"):
			for l.pos < len(body) {
				from, ok := next().(str)
				if !ok {
					break
				}
				add(from, from, next())
			}
		case op("beginbfrange"):
			for l.pos < len(body) {
				lo, ok := next().(str)
				if !ok {
					break
				}
				hi, to := next(), next()
				list, isList := to.(array)
				if !isList {
					add(lo, hi, to)
					continue
				}
				if len(lo) > 4 {
					continue
				}
				first := codeOf(lo)
				for i, one := range list {
					code := first + uint32(i&0xffffff)
					at := str([]byte{byte(code >> 24), byte(code >> 16), byte(code >> 8), byte(code)})
					add(at, at, one)
				}
			}
		}
	}
	slices.SortStableFunc(m.ranges, func(a, b charRange) int { return cmp.Compare(a.lo, b.lo) })
	return m
}

func codeOf(s str) uint32 {
	var n uint32
	for i := 0; i < len(s); i++ {
		n = n<<8 | uint32(s[i])
	}
	return n
}

func utf16Text(s str) string {
	if len(s) == 1 {
		return string(rune(s[0]))
	}
	units := make([]uint16, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		units = append(units, uint16(s[i])<<8|uint16(s[i+1]))
	}
	return string(utf16.Decode(units))
}

// textString is a string outside the pages: a form value, a comment.
func textString(s str) string {
	switch {
	case strings.HasPrefix(string(s), "\xfe\xff"):
		return utf16Text(s[2:])
	case strings.HasPrefix(string(s), "\xef\xbb\xbf"):
		return strings.ToValidUTF8(string(s[3:]), unknown)
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		sb.WriteString(winAnsi[s[i]])
	}
	return sb.String()
}

// font reads a font dictionary; v is usually a reference, which is what the
// result is remembered under.
func (d *document) font(v any) *font {
	num, isRef := v.(ref)
	if isRef {
		if f, ok := d.fonts[int(num)]; ok {
			return f
		}
	}
	f := d.readFont(d.dict(v))
	if isRef && len(d.fonts) < maxFonts {
		d.fonts[int(num)] = f
	}
	return f
}

func (d *document) readFont(dc dict) *font {
	f := &font{defW: 500, simple: &winAnsi}
	defer f.sortWidths()
	if _, body, ok := d.stream(dc["ToUnicode"]); ok {
		if m := d.charMap(body); len(m.ranges) > 0 {
			f.chars = m
		}
	}
	if dc["Subtype"] == name("Type0") {
		f.wide = true
		enc, _ := d.resolve(dc["Encoding"]).(name)
		f.utf16 = strings.HasPrefix(string(enc), "Uni") && (strings.Contains(string(enc), "UCS2") || strings.Contains(string(enc), "UTF16"))
		f.guessed = f.chars == nil && !f.utf16
		f.defW = 1000
		if inner := d.list(dc["DescendantFonts"]); len(inner) > 0 {
			d.wideWidths(f, d.dict(inner[0]))
		}
		return f
	}
	switch enc := d.resolve(dc["Encoding"]).(type) {
	case name:
		f.simple = baseEncoding(enc)
	case dict:
		base, _ := d.resolve(enc["BaseEncoding"]).(name)
		table := *baseEncoding(base)
		code := 0
		diffs, _ := d.resolve(enc["Differences"]).(array)
		for _, v := range diffs {
			switch v := d.resolve(v).(type) {
			case float64:
				code = -1
				if v >= 0 && v <= 255 {
					code = int(v)
				}
			case name:
				if code >= 0 && code < 256 {
					table[code] = glyphText(string(v))
					code++
				}
			}
		}
		f.simple = &table
	default:
		// A symbolic font with its own program and no word on what its codes
		// mean. They are often plain letters all the same, so they are read
		// as such, but nobody can say that nothing was missed.
		desc := d.dict(dc["FontDescriptor"])
		flags, _ := d.resolve(desc["Flags"]).(float64)
		embedded := desc["FontFile"] != nil || desc["FontFile2"] != nil || desc["FontFile3"] != nil
		f.guessed = f.chars == nil && flags >= 0 && flags < 1<<31 && int(flags)&4 != 0 && embedded
	}
	first, _ := d.resolve(dc["FirstChar"]).(float64)
	widths, _ := d.resolve(dc["Widths"]).(array)
	scale := 1.0
	if dc["Subtype"] == name("Type3") {
		// Type 3 widths are in the font's own units.
		if m, ok := d.resolve(dc["FontMatrix"]).(array); ok && len(m) > 0 {
			if a, ok := m[0].(float64); ok && a > 0 {
				scale = a * 1000
			}
		}
	}
	for i, w := range widths {
		if i > 255 || first < 0 || first > 255 {
			break
		}
		if v, ok := d.resolve(w).(float64); ok {
			f.widths = append(f.widths, widthRange{int(first) + i, int(first) + i, v * scale})
		}
	}
	if len(widths) == 0 {
		// The standard fonts state no widths. Digits are what matters here,
		// and they are all one width; Courier is one width throughout.
		w := 556.0
		if base, _ := d.resolve(dc["BaseFont"]).(name); strings.Contains(string(base), "Courier") {
			w, f.defW = 600, 600
		} else if strings.Contains(string(base), "Times") {
			w = 500
		}
		space, hyphen := 250.0, 333.0
		if f.defW == 600 {
			space, hyphen = 600, 600
		}
		f.widths = []widthRange{{' ', ' ', space}, {'-', '-', hyphen}, {'0', '9', w}}
	}
	return f
}

// wideWidths reads a composite font's W: "c [w w w]" and "first last w".
func (d *document) wideWidths(f *font, inner dict) {
	if v, ok := d.resolve(inner["DW"]).(float64); ok {
		f.defW = v
	}
	w, _ := d.resolve(inner["W"]).(array)
	for i := 0; i+1 < len(w); {
		first, ok := d.resolve(w[i]).(float64)
		if !ok || first < 0 || first > 65535 {
			return
		}
		switch next := d.resolve(w[i+1]).(type) {
		case array:
			for j, v := range next {
				if v, ok := v.(float64); ok && int(first)+j <= 65535 && len(f.widths) < 65536 && d.mapped < maxMapped {
					d.mapped++
					f.widths = append(f.widths, widthRange{int(first) + j, int(first) + j, v})
				}
			}
			i += 2
		case float64:
			if i+2 >= len(w) || next > 65535 {
				return
			}
			if v, ok := d.resolve(w[i+2]).(float64); ok && len(f.widths) < 65536 && d.mapped < maxMapped {
				d.mapped++
				f.widths = append(f.widths, widthRange{int(first), int(next), v})
			}
			i += 3
		default:
			return
		}
	}
}

// next takes one code off s: its text, its width, and how many bytes it was.
func (f *font) next(s str) (text string, width float64, n int, known bool) {
	code := int(s[0])
	n = 1
	if f.wide && len(s) > 1 {
		code, n = code<<8|int(s[1]), 2
	}
	width = f.width(code)
	switch {
	case f.chars != nil:
		if t, ok := f.chars.lookup(uint32(code & 0xffff)); ok {
			return t, width, n, true
		}
		if f.wide {
			return unknown, width, n, false
		}
		// Some producers map only the codes that need it.
		t := f.simple[code&0xff]
		return t, width, n, t != unknown
	case f.utf16:
		return string(rune(code)), width, n, true
	case f.wide:
		return unknown, width, n, false
	}
	t := f.simple[code&0xff]
	return t, width, n, t != unknown
}

func baseEncoding(n name) *[256]string {
	if n == "MacRomanEncoding" {
		return &macRoman
	}
	return &winAnsi
}

const (
	winHigh = "€\uFFFD‚ƒ„…†‡ˆ‰Š‹Œ\uFFFDŽ\uFFFD\uFFFD‘’“”•–—˜™š›œ\uFFFDžŸ"
	macHigh = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u00a0ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\uf8ffÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ"

	asciiNames = "space exclam quotedbl numbersign dollar percent ampersand quotesingle parenleft parenright asterisk plus comma hyphen period slash " +
		"zero one two three four five six seven eight nine colon semicolon less equal greater question at"
	latinNames = "exclamdown cent sterling currency yen brokenbar section dieresis copyright ordfeminine guillemotleft logicalnot softhyphen registered macron " +
		"degree plusminus twosuperior threesuperior acute mu paragraph periodcentered cedilla onesuperior ordmasculine guillemotright onequarter onehalf threequarters questiondown " +
		"Agrave Aacute Acircumflex Atilde Adieresis Aring AE Ccedilla Egrave Eacute Ecircumflex Edieresis Igrave Iacute Icircumflex Idieresis " +
		"Eth Ntilde Ograve Oacute Ocircumflex Otilde Odieresis multiply Oslash Ugrave Uacute Ucircumflex Udieresis Yacute Thorn germandbls " +
		"agrave aacute acircumflex atilde adieresis aring ae ccedilla egrave eacute ecircumflex edieresis igrave iacute icircumflex idieresis " +
		"eth ntilde ograve oacute ocircumflex otilde odieresis divide oslash ugrave uacute ucircumflex udieresis yacute thorn ydieresis"
)

var (
	winAnsi, macRoman [256]string
	glyphs            = map[string]string{
		"bracketleft": "[", "backslash": `\`, "bracketright": "]", "asciicircum": "^", "underscore": "_", "grave": "`",
		"braceleft": "{", "bar": "|", "braceright": "}", "asciitilde": "~", "quoteleft": "‘", "quoteright": "’",
		"quotedblleft": "“", "quotedblright": "”", "quotesinglbase": "‚", "quotedblbase": "„", "endash": "–", "emdash": "—",
		"bullet": "•", "ellipsis": "…", "fi": "fi", "fl": "fl", "ff": "ff", "ffi": "ffi", "ffl": "ffl", "minus": "-",
		"nbspace": " ", "nonbreakingspace": " ", "sfthyphen": "-", "Euro": "€", "trademark": "™", "dagger": "†", "daggerdbl": "‡",
		"guilsinglleft": "‹", "guilsinglright": "›", "Scaron": "Š", "scaron": "š", "Zcaron": "Ž", "zcaron": "ž", "OE": "Œ", "oe": "œ",
		"Ydieresis": "Ÿ", "florin": "ƒ", "circumflex": "ˆ", "tilde": "˜", "perthousand": "‰", "fraction": "⁄", "dotlessi": "ı",
		"Lslash": "Ł", "lslash": "ł", "slashzero": "0",
	}
)

func init() {
	for i := range 256 {
		winAnsi[i] = string(rune(i))
		if i < 0x20 {
			winAnsi[i] = " "
		}
	}
	macRoman = winAnsi
	i := 0x80
	for _, r := range winHigh {
		winAnsi[i] = string(r)
		i++
	}
	i = 0x80
	for _, r := range macHigh {
		macRoman[i] = string(r)
		i++
	}
	// These read as what a pattern expects to find.
	winAnsi[0xa0], macRoman[0xca], winAnsi[0xad] = " ", " ", "-"
	macRoman[0xde], macRoman[0xdf] = "fi", "fl"
	for i, n := range strings.Fields(asciiNames) {
		glyphs[n] = string(rune(' ' + i))
	}
	for i, n := range strings.Fields(latinNames) {
		glyphs[n] = string(rune(0xa1 + i))
	}
}

// glyphText is what a glyph's name says it is.
func glyphText(n string) string {
	if t, ok := glyphs[n]; ok {
		return t
	}
	if len(n) == 1 {
		return n
	}
	if n == ".notdef" {
		return ""
	}
	if base, _, ok := strings.Cut(n, "."); ok && base != "" {
		return glyphText(base) // one.tabular, a.small
	}
	hex, ok := strings.CutPrefix(n, "uni")
	if ok && len(hex) > 4 {
		hex = hex[:4]
	}
	if !ok {
		hex, ok = strings.CutPrefix(n, "u")
	}
	if ok && len(hex) >= 4 && len(hex) <= 6 {
		if v, err := strconv.ParseUint(hex, 16, 32); err == nil && v <= utf8.MaxRune {
			return string(rune(v))
		}
	}
	return unknown
}
