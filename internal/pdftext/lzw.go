package pdftext

// undoLZW undoes LZWDecode: codes of 9 to 12 bits, highest bit first. early is
// the format's EarlyChange, by which codes grow one entry sooner than in GIF;
// compress/lzw knows only GIF's way. ok is false when the data ends or breaks
// before its end mark, or does not fit in room; what was read is returned.
func undoLZW(raw []byte, early, room int) (out []byte, ok bool) {
	const (
		clear = 256
		eod   = 257
		first = 258
		limit = 4096
	)
	// An entry is a piece of what was already written: where it starts and
	// how long it is. Each is the entry before it and one byte more.
	var at, size [limit]int
	next, width := first, 9
	prevAt, prevSize := 0, 0
	acc, bits := 0, 0
	for _, b := range raw {
		acc, bits = acc<<8|int(b), bits+8
		if bits < width {
			continue
		}
		bits -= width
		code := acc >> bits
		acc &= 1<<bits - 1

		start, n := len(out), 1
		switch {
		case code == clear:
			next, width, prevSize = first, 9, 0
			continue
		case code == eod:
			return out, true
		case code < clear:
			out = append(out, byte(code))
		case prevSize == 0 || code > next || code == next && next == limit:
			return out, false
		default:
			from := prevAt
			n = prevSize + 1
			if code < next {
				from, n = at[code], size[code]
			}
			if len(out)+n > room {
				return out, false
			}
			// Byte by byte: the entry being defined overlaps its own copy.
			for i := range n {
				out = append(out, out[from+i])
			}
		}
		if len(out) > room {
			return out[:room], false
		}
		if prevSize > 0 && next < limit {
			at[next], size[next] = prevAt, prevSize+1
			next++
		}
		prevAt, prevSize = start, n
		if next+early >= 1<<width && width < 12 {
			width++
		}
	}
	return out, false
}
