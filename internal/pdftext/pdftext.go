// Package pdftext reads the text of PDF files, enough of it for a search.
//
// The files are whatever is on an endpoint, and the agent that reads them is
// an administrator, so the format is treated as hostile: memory, unpacked
// bytes and time are bounded, nothing in a file is executed or fetched, and
// everything that could not be read is said, because a search that reports
// an unreadable file as holding nothing is worse than one that skips it.
//
// It is not a renderer. It unpacks the Flate, LZW and ASCII filters, follows
// the operators that show text, and maps codes to characters with the font's
// ToUnicode map or encoding. A file encrypted with AES-256 is read if it
// opens without a password. Images of text are not read.
//
// Written here rather than taken from a library: the maintained ones in Go
// are whole PDF toolkits, with far more code for such a file to reach.
package pdftext

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"unicode"
)

var (
	// ErrNotPDF is a file with no PDF header.
	ErrNotPDF = errors.New("not a PDF file")
	// ErrEncrypted is a file that does not open without a password, or is
	// encrypted in one of the ways from before AES-256.
	ErrEncrypted = errors.New("the PDF is encrypted, with a password or an older method")
	// ErrNoText is a file in which no text was found: scanned pages, or
	// nothing this package can read.
	ErrNoText = errors.New("no text could be read from the PDF")
)

const (
	maxFormDepth = 8
	maxSaved     = 256
	// scannedPage is how few characters a page mostly covered by an image
	// has when it is a scan with a stamp on it rather than a page of text.
	scannedPage = 50
)

// Extract returns the text of a PDF, up to maxText bytes. partial says that
// some of the file could not be read: an encrypted part, a page that is only
// an image, a font that does not say what its characters are, or a limit
// that was reached. ctx bounds the time; running out is partial, not an error.
func Extract(ctx context.Context, data []byte, maxText int) (text string, partial bool, err error) {
	if !bytes.Contains(data[:min(len(data), 1024)], []byte("%PDF-")) {
		return "", false, ErrNotPDF
	}
	d := open(ctx, data)
	if d == nil {
		return "", true, ErrEncrypted
	}
	r := &reader{d: d, max: maxText}
	for _, num := range d.pages {
		if r.full() || d.stopped() {
			break
		}
		r.page(num)
	}
	for _, s := range d.fields {
		if r.full() {
			break
		}
		r.write("\n" + textString(s))
	}
	if strings.TrimSpace(r.out.String()) == "" {
		return "", true, ErrNoText
	}
	return r.out.String(), d.partial, nil
}

// matrix maps (x, y) to (a*x + c*y + e, b*x + d*y + f).
type matrix struct{ a, b, c, d, e, f float64 }

var identity = matrix{a: 1, d: 1}

// then applies m first and n after it.
func (m matrix) then(n matrix) matrix {
	return matrix{
		m.a*n.a + m.b*n.c, m.a*n.b + m.b*n.d,
		m.c*n.a + m.d*n.c, m.c*n.b + m.d*n.d,
		m.e*n.a + m.f*n.c + n.e, m.e*n.b + m.f*n.d + n.f,
	}
}

type state struct {
	ctm                                  matrix
	font                                 *font
	size, charSp, wordSp, scale, leading float64
}

// reader draws pages without drawing: it keeps where text goes, to know which
// strings touch, and collects the text.
type reader struct {
	d   *document
	max int
	out strings.Builder

	state
	saved    []state
	tm, line matrix

	ended      bool // endX, endY hold where the last string ended
	endX, endY float64
	lastSpace  bool

	// The page being read.
	chars, lost int
	images      bool
	imageArea   float64
}

func (r *reader) full() bool {
	if r.out.Len() >= r.max {
		r.d.partial = true
		return true
	}
	return false
}

func (r *reader) write(s string) {
	if s == "" || r.full() {
		return
	}
	r.out.WriteString(s)
	last := s[len(s)-1]
	r.lastSpace = last == ' ' || last == '\n'
}

func (r *reader) page(num int) {
	v, _ := r.d.object(num)
	page, _ := v.(dict)
	r.state = state{ctm: identity, scale: 1}
	r.saved, r.ended = r.saved[:0], false
	r.chars, r.lost, r.images, r.imageArea = 0, 0, false, 0

	resources, box := page["Resources"], page["MediaBox"]
	for up, i := page, 0; i < maxDepth && (resources == nil || box == nil); i++ {
		if up = r.d.dict(up["Parent"]); up == nil {
			break
		}
		if resources == nil {
			resources = up["Resources"]
		}
		if box == nil {
			box = up["MediaBox"]
		}
	}
	// The parts of a page's contents are one stream: an operator may be cut
	// in two between them.
	var body []byte
	parts := []any{page["Contents"]}
	if list, ok := r.d.resolve(page["Contents"]).(array); ok {
		parts = list
	}
	for _, part := range parts {
		if part == nil {
			continue
		}
		_, b, ok := r.d.stream(part)
		if !ok || len(body)+len(b) > maxStream {
			r.d.partial = true
			continue
		}
		body = append(append(body, b...), '\n')
	}
	r.run(body, r.d.dict(resources), 0)
	r.write("\n")

	switch {
	case r.chars == 0 && r.images,
		r.chars < scannedPage && r.imageArea > r.pageArea(box)/2,
		r.lost > 0 && r.lost*10 >= r.chars:
		r.d.partial = true
	}
}

func (r *reader) pageArea(box any) float64 {
	b, _ := r.d.resolve(box).(array)
	var v [4]float64
	for i := range v {
		if i >= len(b) {
			return 612 * 792
		}
		v[i], _ = r.d.resolve(b[i]).(float64)
	}
	if area := math.Abs((v[2] - v[0]) * (v[3] - v[1])); area > 0 {
		return area
	}
	return 612 * 792
}

// run follows the operators of a page's or a form's content.
func (r *reader) run(body []byte, resources dict, depth int) {
	l := &lexer{b: body}
	var args []any
	num := func(i int) float64 {
		if i < len(args) {
			v, _ := args[i].(float64)
			return v
		}
		return 0
	}
	mat := func() matrix { return matrix{num(0), num(1), num(2), num(3), num(4), num(5)} }
	saved := len(r.saved)
	for l.pos < len(l.b) {
		if r.d.stopped() || r.full() {
			break
		}
		l.nodes = 0
		v := l.value(0, false)
		o, isOp := v.(op)
		if !isOp {
			if _, stray := v.(end); !stray && len(args) < 64 {
				args = append(args, v)
			}
			continue
		}
		switch o {
		case "q":
			if len(r.saved) < maxSaved {
				r.saved = append(r.saved, r.state)
			}
		case "Q":
			if n := len(r.saved); n > saved {
				r.state, r.saved = r.saved[n-1], r.saved[:n-1]
			}
		case "cm":
			r.ctm = mat().then(r.ctm)
		case "BT":
			r.tm, r.line = identity, identity
		case "Tf":
			if len(args) >= 2 {
				if n, ok := args[0].(name); ok {
					r.font = r.d.font(r.d.dict(resources["Font"])[n])
				}
				r.size = num(1)
			}
		case "Tc":
			r.charSp = num(0)
		case "Tw":
			r.wordSp = num(0)
		case "Tz":
			r.scale = num(0) / 100
		case "TL":
			r.leading = num(0)
		case "Td":
			r.move(num(0), num(1))
		case "TD":
			r.leading = -num(1)
			r.move(num(0), num(1))
		case "Tm":
			r.tm = mat()
			r.line = r.tm
		case "T*":
			r.move(0, -r.leading)
		case "Tj":
			r.showArg(args, 0)
		case "'":
			r.move(0, -r.leading)
			r.showArg(args, 0)
		case `"`:
			r.wordSp, r.charSp = num(0), num(1)
			r.move(0, -r.leading)
			r.showArg(args, 2)
		case "TJ":
			if len(args) > 0 {
				list, _ := args[0].(array)
				for _, v := range list {
					switch v := v.(type) {
					case str:
						r.show(v)
					case float64:
						r.advance(-v / 1000 * r.size * r.scale)
					}
				}
			}
		case "Do":
			if len(args) > 0 {
				if n, ok := args[0].(name); ok {
					r.paint(r.d.dict(resources["XObject"])[n], resources, depth)
				}
			}
		case "BI":
			r.images = true
			r.imageArea += math.Abs(r.ctm.a*r.ctm.d - r.ctm.b*r.ctm.c)
			skipInlineImage(l)
		}
		args = args[:0]
	}
	r.saved = r.saved[:saved]
}

// paint is the Do operator: a form is more content, an image is only noted.
func (r *reader) paint(v any, outer dict, depth int) {
	num, ok := v.(ref)
	if !ok {
		return
	}
	val, _ := r.d.object(int(num))
	dc, _ := val.(dict)
	switch r.d.resolve(dc["Subtype"]) {
	case name("Image"):
		r.images = true
		r.imageArea += math.Abs(r.ctm.a*r.ctm.d - r.ctm.b*r.ctm.c)
	case name("Form"):
		if depth >= maxFormDepth {
			r.d.partial = true
			return
		}
		_, body, ok := r.d.stream(v)
		if !ok {
			r.d.partial = true
			return
		}
		resources := outer
		if own := r.d.dict(dc["Resources"]); own != nil {
			resources = own
		}
		before, tm, line := r.state, r.tm, r.line
		if m, ok := r.d.resolve(dc["Matrix"]).(array); ok && len(m) == 6 {
			var n [6]float64
			for i := range n {
				n[i], _ = m[i].(float64)
			}
			r.ctm = matrix{n[0], n[1], n[2], n[3], n[4], n[5]}.then(r.ctm)
		}
		r.run(body, resources, depth+1)
		r.state, r.tm, r.line = before, tm, line
	}
}

// skipInlineImage steps over the data of an image written into the content,
// which ends at an EI that stands alone.
func skipInlineImage(l *lexer) {
	i := bytes.Index(l.b[l.pos:], []byte("ID"))
	if i < 0 {
		l.pos = len(l.b)
		return
	}
	for l.pos += i + 2; l.pos < len(l.b); l.pos += 2 {
		i := bytes.Index(l.b[l.pos:], []byte("EI"))
		if i < 0 {
			break
		}
		l.pos += i
		after := l.pos + 2
		if isSpace(l.b[l.pos-1]) && (after == len(l.b) || isSpace(l.b[after])) {
			l.pos = after
			return
		}
	}
	l.pos = len(l.b)
}

func (r *reader) move(x, y float64) {
	r.line = matrix{1, 0, 0, 1, x, y}.then(r.line)
	r.tm = r.line
}

func (r *reader) advance(x float64) { r.tm = matrix{1, 0, 0, 1, x, 0}.then(r.tm) }

func (r *reader) showArg(args []any, i int) {
	if i < len(args) {
		if s, ok := args[i].(str); ok {
			r.show(s)
		}
	}
}

func (r *reader) show(s str) {
	if len(s) == 0 {
		return
	}
	f := r.font
	if f == nil {
		f = r.d.font(nil)
		r.font = f
	}
	if f.guessed {
		r.d.partial = true
	}
	r.gap()
	for len(s) > 0 {
		text, width, n, known := f.next(s)
		if !known {
			r.lost++
		}
		step := width/1000*r.size + r.charSp
		if n == 1 && s[0] == ' ' {
			step += r.wordSp
		}
		r.advance(step * r.scale)
		s = s[n:]
		r.write(text)
		for _, c := range text {
			if !unicode.IsSpace(c) {
				r.chars++
			}
		}
		if r.full() {
			break
		}
	}
	at := r.tm.then(r.ctm)
	r.endX, r.endY, r.ended = at.e, at.f, true
}

// gap writes what stands between the last string and this one: nothing when
// they touch, as in a number drawn digit by digit, a space, or a new line.
func (r *reader) gap() {
	if !r.ended {
		return
	}
	at := r.tm.then(r.ctm)
	along := math.Hypot(at.a, at.b)
	em := math.Abs(r.size) * along
	dx, dy := at.e-r.endX, at.f-r.endY
	if !(em > 0) || math.IsInf(em, 0) {
		if !r.lastSpace {
			r.write(" ")
		}
		return
	}
	forward := (dx*at.a + dy*at.b) / along / em
	across := math.Abs(dx*at.b-dy*at.a) / along / em
	switch {
	case across > 0.4:
		r.write("\n")
	case (forward > 0.17 || forward < -0.6) && !r.lastSpace:
		r.write(" ")
	}
}
