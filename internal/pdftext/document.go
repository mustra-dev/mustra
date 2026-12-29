package pdftext

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/ascii85"
	"errors"
	"io"
	"slices"
)

const (
	// maxInflated bounds what one file may expand to over all its streams,
	// maxStream one stream, and maxKept what is held on to (object streams).
	maxInflated = 64 << 20
	maxStream   = 16 << 20
	maxKept     = 16 << 20
	maxObjects  = 200_000
	maxPages    = 20_000
	// maxDamaged is how many objects that do not end where they should are
	// read again from their start.
	maxDamaged = 100
)

// place is where an object is: in the file, or in an unpacked object stream.
type place struct {
	buf        []byte
	at         int
	start, end int // its stream, in buf; end 0 for none
	num, gen   int // what its encryption key is made of
}

type document struct {
	ctx      context.Context
	data     []byte
	objects  map[int]place
	pages    []int
	fields   []str // what was typed into forms, and comments
	inflated int
	kept     int
	encrypt  any // the last encryption dictionary named, with its file's ID
	id       any
	crypt    *crypt // set when that was opened
	partial  bool   // something in the file could not be read
	fonts    map[int]*font
	mapped   int // character map and width entries held, over all fonts
}

// open finds every object by looking for it rather than by following the
// cross-reference table: the table is often damaged, and reading everything
// is what a search wants anyway. Of an object written twice the later
// counts, as it does for a reader.
//
// It is nil when the file is encrypted and does not open without a password.
func open(ctx context.Context, data []byte) *document {
	d := scan(ctx, data, nil)
	if d.encrypt == nil {
		return d
	}
	// Where the encryption is described is known only now, and the object
	// streams could not be read without it: once more, with the key.
	c := d.newCrypt(d.encrypt, d.id)
	if c == nil {
		return nil
	}
	return scan(ctx, data, c)
}

func scan(ctx context.Context, data []byte, c *crypt) *document {
	d := &document{ctx: ctx, data: data, crypt: c, objects: map[int]place{}, fonts: map[int]*font{}}
	d.findTrailers()
	noEnd := false
	damaged := 0
	for pos := 0; pos < len(data) && !d.stopped(); {
		i := bytes.Index(data[pos:], []byte("obj"))
		if i < 0 {
			break
		}
		at := pos + i
		pos = at + 3
		num, gen, ok := objectNumber(data[:at])
		if !ok {
			continue
		}
		if len(d.objects) >= maxObjects {
			d.partial = true
			break
		}
		l := &lexer{b: data, pos: pos}
		v := l.value(0, true)
		p := place{buf: data, at: pos, num: num, gen: gen}
		dc, isDict := v.(dict)
		if isDict && l.hasWord("stream") {
			start := l.pos
			if start < len(data) && data[start] == '\r' {
				start++
			}
			if start < len(data) && data[start] == '\n' {
				start++
			}
			end := streamEnd(data, start, dc["Length"], &noEnd)
			p.start, p.end = start, end
			l.pos = end
		} else if !l.hasWord("endobj") {
			if damaged++; damaged <= maxDamaged {
				l.pos = pos
			}
		}
		pos = max(pos, l.pos)
		d.objects[num] = p
		d.note(p, dc)
		if dc["Type"] == name("ObjStm") {
			d.unpack(dc, p)
		}
	}
	return d
}

func (d *document) stopped() bool {
	if d.ctx.Err() != nil {
		d.partial = true
		return true
	}
	return false
}

// objectNumber reads "12 0 " backwards from the end of b.
func objectNumber(b []byte) (num, gen int, ok bool) {
	i := len(b)
	digits := func() (string, bool) {
		j := i
		for j > 0 && isSpace(b[j-1]) && i-j < 16 {
			j--
		}
		k := j
		for k > 0 && b[k-1] >= '0' && b[k-1] <= '9' && j-k < 10 {
			k--
		}
		i = k
		return string(b[k:j]), k < j
	}
	number := func(word string) (n int) {
		for _, c := range word {
			n = n*10 + int(c-'0')
		}
		return n
	}
	second, ok := digits()
	if !ok || i == 0 || !isSpace(b[i-1]) {
		return 0, 0, false
	}
	first, ok := digits()
	if !ok || len(first) > 9 {
		return 0, 0, false
	}
	if len(second) <= 5 {
		gen = number(second)
	}
	return number(first), gen, true
}

// streamEnd trusts the stated length only when endstream follows it. noEnd
// remembers that there is no endstream further on, so a file full of
// unfinished streams is not searched to its end for each of them.
func streamEnd(data []byte, start int, length any, noEnd *bool) int {
	if n, ok := length.(float64); ok && n >= 0 && n <= float64(len(data)-start) {
		end := start + int(n)
		if (&lexer{b: data, pos: end}).hasWord("endstream") {
			return end
		}
	}
	if *noEnd {
		return len(data)
	}
	i := bytes.Index(data[start:], []byte("endstream"))
	if i < 0 {
		*noEnd = true
		return len(data)
	}
	return start + i
}

func (d *document) findTrailers() {
	pos := 0
	for range 1000 {
		i := bytes.Index(d.data[pos:], []byte("trailer"))
		if i < 0 {
			return
		}
		pos += i + len("trailer")
		l := &lexer{b: d.data, pos: pos}
		if t, ok := l.value(0, true).(dict); ok {
			d.noteEncryption(t)
			pos = l.pos
		}
	}
}

func (d *document) noteEncryption(t dict) {
	if t["Encrypt"] != nil {
		d.encrypt, d.id = t["Encrypt"], t["ID"]
	}
}

// note keeps what an object says that is not reached by drawing the pages.
func (d *document) note(p place, dc dict) {
	if dc == nil {
		return
	}
	switch dc["Type"] {
	case name("Page"):
		if len(d.pages) < maxPages {
			d.pages = append(d.pages, p.num)
		} else {
			d.partial = true
		}
	case name("XRef"):
		d.noteEncryption(dc)
	case name("EmbeddedFile"):
		d.partial = true // an attachment, which is not opened
	}
	// A signature's Contents is the signature.
	if dc["ByteRange"] != nil {
		return
	}
	for _, key := range []name{"V", "Contents"} {
		s, _ := dc[key].(str)
		// What is packed in an object stream was decrypted with it.
		if d.crypt != nil && p.gen >= 0 {
			b, ok := d.crypt.open(d.crypt.strings, p.num, p.gen, []byte(s))
			if !ok {
				d.partial = true
			}
			s = str(b)
		}
		if s != "" {
			d.fields = append(d.fields, s)
		}
	}
}

// unpack registers the objects packed into an object stream.
func (d *document) unpack(dc dict, p place) {
	body, ok := d.decode(dc, p)
	if !ok || d.kept+len(body) > maxKept {
		d.partial = true
		if !ok {
			return
		}
		body = body[:max(0, maxKept-d.kept)]
	}
	d.kept += len(body)
	first, _ := d.resolve(dc["First"]).(float64)
	count, _ := d.resolve(dc["N"]).(float64)
	if first < 0 || first > float64(len(body)) {
		d.partial = true
		return
	}
	l := &lexer{b: body[:int(first)]}
	for i := 0; float64(i) < count && !d.stopped(); i++ {
		l.nodes = 0
		num, ok1 := l.value(0, false).(float64)
		off, ok2 := l.value(0, false).(float64)
		if !ok1 || !ok2 {
			return
		}
		if num < 0 || num > 1e9 || off < 0 || off > float64(len(body))-first {
			continue
		}
		if len(d.objects) >= maxObjects {
			d.partial = true
			return
		}
		q := place{buf: body, at: int(first) + int(off), num: int(num), gen: -1}
		d.objects[int(num)] = q
		inner, _ := (&lexer{b: body, pos: q.at}).value(0, true).(dict)
		d.note(q, inner)
	}
}

// object reads an object again from where it is. Nothing parsed is kept: a
// file's worth of parsed values is many times the file.
func (d *document) object(num int) (any, place) {
	p, ok := d.objects[num]
	if !ok || d.stopped() {
		return nil, place{}
	}
	return (&lexer{b: p.buf, pos: p.at}).value(0, true), p
}

func (d *document) resolve(v any) any {
	for range 8 {
		r, ok := v.(ref)
		if !ok {
			return v
		}
		v, _ = d.object(int(r))
	}
	return nil
}

func (d *document) dict(v any) dict {
	out, _ := d.resolve(v).(dict)
	return out
}

// stream is a referenced stream's dictionary and decoded data.
func (d *document) stream(v any) (dict, []byte, bool) {
	r, ok := v.(ref)
	if !ok {
		return nil, nil, false
	}
	val, p := d.object(int(r))
	if next, again := val.(ref); again {
		val, p = d.object(int(next))
	}
	dc, ok := val.(dict)
	if !ok || p.end == 0 {
		return nil, nil, false
	}
	body, ok := d.decode(dc, p)
	return dc, body, ok
}

// decode undoes a stream's filters within the file's allowance. What could
// be read of a damaged or oversized stream is returned and noted as partial.
func (d *document) decode(dc dict, p place) ([]byte, bool) {
	raw := p.buf[p.start:p.end]
	filters := d.list(dc["Filter"])
	parms := d.list(dc["DecodeParms"])
	if len(filters) > 4 {
		d.partial = true
		return nil, false
	}
	if d.crypt != nil && dc["Type"] != name("XRef") {
		m := d.crypt.streams
		// A stream can name its own filter; only "as it is" is in use.
		if len(filters) > 0 && d.resolve(filters[0]) == name("Crypt") {
			if len(parms) == 0 {
				m = plain
			} else if n := d.resolve(d.dict(parms[0])["Name"]); n == nil || n == name("Identity") {
				m = plain
			}
		}
		if m != plain {
			if len(raw) > maxInflated-d.inflated {
				d.partial = true
				return nil, false
			}
			d.inflated += len(raw)
			var ok bool
			if raw, ok = d.crypt.open(m, p.num, p.gen, raw); !ok {
				d.partial = true
			}
		}
	}
	for i, f := range filters {
		room := min(maxStream, maxInflated-d.inflated)
		if room <= 0 || d.stopped() {
			d.partial = true
			return nil, false
		}
		switch d.resolve(f) {
		case name("FlateDecode"), name("Fl"):
			raw = d.inflate(raw, room)
			if i < len(parms) {
				var ok bool
				if raw, ok = d.unpredict(raw, d.dict(parms[i])); !ok {
					d.partial = true
					return nil, false
				}
			}
		case name("LZWDecode"), name("LZW"):
			var parm dict
			if i < len(parms) {
				parm = d.dict(parms[i])
			}
			early := 1
			if d.resolve(parm["EarlyChange"]) == float64(0) {
				early = 0
			}
			var ok bool
			if raw, ok = undoLZW(raw, early, room); !ok {
				d.partial = true
			}
			if raw, ok = d.unpredict(raw, parm); !ok {
				d.partial = true
				return nil, false
			}
		case name("Crypt"): // undone above
		case name("ASCIIHexDecode"), name("AHx"):
			raw = []byte((&lexer{b: raw}).hex())
		case name("ASCII85Decode"), name("A85"):
			raw = d.ascii85(raw)
		default:
			d.partial = true
			return nil, false
		}
		d.inflated += len(raw)
	}
	return raw, true
}

func (d *document) list(v any) []any {
	switch v := d.resolve(v).(type) {
	case nil:
		return nil
	case array:
		return v
	default:
		return []any{v}
	}
}

func (d *document) inflate(raw []byte, room int) []byte {
	// The zlib header; its checksum at the end is often missing.
	if len(raw) >= 2 && raw[0]&0x0f == 8 && (int(raw[0])<<8|int(raw[1]))%31 == 0 {
		raw = raw[2:]
	}
	r := flate.NewReader(bytes.NewReader(raw))
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, int64(room)+1))
	if len(out) > room {
		out = out[:room]
		d.partial = true
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		d.partial = true
	}
	return out
}

func (d *document) ascii85(raw []byte) []byte {
	if i := bytes.IndexByte(raw, '~'); i >= 0 {
		raw = raw[:i]
	}
	raw = bytes.TrimPrefix(bytes.TrimSpace(raw), []byte("<~"))
	// "z" is four bytes for one.
	out := make([]byte, 4*len(raw)+4)
	if len(out) > maxStream {
		d.partial = true
		return nil
	}
	n, _, err := ascii85.Decode(out, raw, true)
	if err != nil {
		d.partial = true
	}
	return out[:n]
}

// unpredict undoes the PNG predictors, which object streams may use.
func (d *document) unpredict(b []byte, parms dict) ([]byte, bool) {
	number := func(key name, def int) int {
		if v, ok := d.resolve(parms[key]).(float64); ok && v >= 1 && v <= 1<<20 {
			return int(v)
		}
		return def
	}
	switch p := number("Predictor", 1); {
	case p == 1:
		return b, true
	case p < 10:
		return nil, false
	}
	bits := number("Colors", 1) * number("BitsPerComponent", 8)
	row := (number("Columns", 1)*bits + 7) / 8
	bpp := max(1, bits/8)
	if row <= 0 || row > maxStream {
		return nil, false
	}
	out := make([]byte, 0, len(b))
	prev := make([]byte, row)
	for len(b) > 1 {
		kind := b[0]
		b = b[1:]
		cur := slices.Clone(b[:min(row, len(b))])
		b = b[len(cur):]
		for i := range cur {
			var left, corner byte
			if i >= bpp {
				left, corner = cur[i-bpp], prev[i-bpp]
			}
			switch kind {
			case 1:
				cur[i] += left
			case 2:
				cur[i] += prev[i]
			case 3:
				cur[i] += byte((int(left) + int(prev[i])) / 2)
			case 4:
				cur[i] += paeth(left, prev[i], corner)
			}
		}
		out = append(out, cur...)
		if len(cur) < row {
			break
		}
		prev = cur
	}
	return out, true
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
